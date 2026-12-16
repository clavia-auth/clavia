"""Compare a conformance run with conformance/baseline.json, and keep what the suite exported.

Reads every plan the suite ran (its API, as the suite's own scripts read it: `api/plan`, `api/info/{id}`),
takes each module's latest outcome (PASSED, WARNING, REVIEW, SKIPPED, FAILED; a module with no result is
its status, such as INTERRUPTED), and compares them with the baseline, module by module, in both
directions: a worse outcome is a regression, a better one means the baseline is stale, and a module
appearing or disappearing is a change too. Any difference exits 1.

Each server under test is a plan alias (`provision.py --alias`): `clavia`, the system tenant, and `clavia-acme`, the
tenant acme (docs/design/multi-tenancy.md §8). Every one of them is held to the same baseline: a tenant is an OpenID
provider like the system tenant, and nothing in the protocol may differ.

It writes, under --out: `results.json` (the system tenant's outcomes, the baseline's form), `results-<alias>.json`
for each other alias, `report.md` (the differences, for the issue a scheduled run opens) and each plan's HTML
export. The outcomes are printed as well, so a
run's log is enough to write a new baseline (or pass --write-baseline).

Standard library only.
"""

import argparse
import json
import ssl
import sys
import urllib.parse
import urllib.request
from pathlib import Path

# The system tenant's plans: provision.py's default alias, what baseline.json records.
SYSTEM = "clavia"

# Aliases that run other plans, each held to a baseline of its own, `baseline-<alias>.json` beside baseline.json:
# the comprehensive plan with private_key_jwt (#509). Any other alias (a tenant) is held to baseline.json.
OWN_BASELINES = ["clavia-private-key-jwt"]

# Better first: a change towards the start is an improvement, towards the end a regression.
ORDER = ["PASSED", "REVIEW", "WARNING", "SKIPPED", "FAILED"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--suite", required=True, help="The suite's base URL")
    parser.add_argument("--ca", help="A CA bundle to trust for the suite's certificate")
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--write-baseline", action="store_true", help="Record this run as the baseline")
    parser.add_argument("--expect", nargs="*", default=[SYSTEM],
                        help="The aliases that must have run: a plan the suite refused to create is a failure")
    args = parser.parse_args()

    context = ssl.create_default_context(cafile=args.ca)
    suite = args.suite.rstrip("/")
    args.out.mkdir(parents=True, exist_ok=True)

    by_alias: dict[str, dict[str, str]] = {}
    for plan in fetch(context, f"{suite}/api/plan?" + urllib.parse.urlencode({"length": 100, "start": 0}))["data"]:
        name = plan["planName"] + variant(plan.get("variant"))
        config = plan.get("config") or fetch(context, f"{suite}/api/plan/{plan['_id']}").get("config") or {}
        alias = str(config.get("alias") or SYSTEM)
        results = by_alias.setdefault(alias, {})
        for module in plan.get("modules", []):
            instances = module.get("instances") or []
            key = f"{name} / {module['testModule']}{variant(module.get('variant'))}"
            if not instances:
                results[key] = "NOT_RUN"
                continue
            info = fetch(context, f"{suite}/api/info/{instances[-1]}")
            # The suite stops a module at its first failure: INTERRUPTED, its result FAILED. The result is the
            # outcome; the status only when there is none (a module that broke before deciding anything).
            results[key] = str(info.get("result") or info.get("status") or "UNKNOWN")
        export = download(context, f"{suite}/api/plan/exporthtml/{plan['_id']}")
        (args.out / f"{alias}-{plan['planName']}-{plan['_id']}.zip").write_bytes(export)

    by_alias.setdefault(SYSTEM, {})
    for alias in by_alias:
        by_alias[alias] = dict(sorted(by_alias[alias].items()))
        name = "results.json" if alias == SYSTEM else f"results-{alias}.json"
        (args.out / name).write_text(json.dumps(by_alias[alias], indent=2) + "\n")
        print(f"Outcomes of this run against {alias}:")
        print(json.dumps(by_alias[alias], indent=2))

    def baseline_of(alias: str) -> Path:
        return args.baseline.with_name(f"baseline-{alias}.json") if alias in OWN_BASELINES else args.baseline

    if args.write_baseline:
        for alias in [SYSTEM, *[own for own in OWN_BASELINES if own in by_alias]]:
            baseline_of(alias).write_text(json.dumps(by_alias[alias], indent=2) + "\n")
            print(f"Recorded {alias}'s as {baseline_of(alias)}.")
        return 0

    sections = []
    differs = False
    # A plan that never ran (the suite refused to create it, its provisioning failed) has no outcome to compare:
    # without this, its absence would read as every module matching.
    for missing in [alias for alias in args.expect if alias not in by_alias or not by_alias[alias]]:
        differs = True
        sections.append(f"## Against `{missing}`\n\nNo plan ran against it: read the run's log for why.\n")
    for alias, results in sorted(by_alias.items(), key=lambda item: item[0] != SYSTEM):
        path = baseline_of(alias)
        baseline = json.loads(path.read_text()) if path.exists() else {}
        differences = []
        for key in sorted(set(baseline) | set(results)):
            expected, actual = baseline.get(key), results.get(key)
            if expected != actual:
                differences.append((key, expected, actual, direction(expected, actual)))
        differs = differs or bool(differences)
        sections.append(f"## Against `{alias}` (held to `{path.name}`)\n\n" + render(differences, results))

    report = "\n".join(sections)
    (args.out / "report.md").write_text(report)
    print(report)

    return 1 if differs else 0


def variant(value) -> str:
    """A plan's or a module's variant, as the suite names one: [key=value][...], keys sorted."""
    if not value:
        return ""
    return "".join(f"[{key}={value[key]}]" for key in sorted(value))


def direction(expected, actual) -> str:
    if expected is None:
        return "new module"
    if actual is None:
        return "module gone"
    rank = lambda outcome: ORDER.index(outcome) if outcome in ORDER else len(ORDER)
    return "regression" if rank(actual) > rank(expected) else "now better: the baseline is stale"


def render(differences, results) -> str:
    if not differences:
        return f"Every one of the {len(results)} modules has its baseline outcome.\n"
    lines = [
        f"{len(differences)} of {len(results)} modules differ from the baseline:",
        "",
        "| Module | Baseline | This run | |",
        "|---|---|---|---|",
    ]
    for key, expected, actual, why in differences:
        lines.append(f"| `{key}` | {expected or '—'} | {actual or '—'} | {why} |")
    lines += [
        "",
        "A regression is a bug or a change to explain. A module that now does better means the baseline",
        "is stale: update it (`compare.py --write-baseline`, or by hand) in the change that improved it.",
        "",
    ]
    return "\n".join(lines)


def fetch(context, url: str) -> dict:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"Accept": "application/json"}),
                                context=context, timeout=60) as response:
        return json.load(response)


def download(context, url: str) -> bytes:
    with urllib.request.urlopen(url, context=context, timeout=120) as response:
        return response.read()


if __name__ == "__main__":
    sys.exit(main())
