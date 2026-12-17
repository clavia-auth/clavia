<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Deployment;

use Clavia\Configuration\Version;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;

/**
 * The production kit (deploy/, docs/PRODUCTION.md) kept in step with the code it ships: the
 * production Caddyfile with the development one's security rules, both kits with every scheduled
 * command, and every place that names a release with the same version.
 */
final class DeploymentKitTest extends TestCase
{
    private const string ROOT = __DIR__ . '/../../..';

    /** The directives of a Caddyfile that are security rules. */
    private const string SECURITY_RULE = '/^(Strict-Transport-Security|X-Content-Type-Options|X-Frame-Options'
        . '|Referrer-Policy|-Status|Cache-Control "no-store"|@sensitive'
        . '|handle \/(api|scim|auth\/static|metrics|tls\/ask)|try_files|@dashboard|redir \* \/dashboard'
        . '|strict_sni_host|ask http|@(auth|management) host|import (auth|management)_host|@tenant_dashboard)/';

    /** What the console's commands ask to be run on a schedule (their own descriptions say so). */
    private const array SCHEDULED = [
        'jobs:run',
        'webhooks:deliver',
        'fga:sync',
        'audit:purge',
        'clients:purge-unused',
        'domains:check',
    ];

    /**
     * The development Caddyfile's lines that are security rules: the response headers, what is
     * kept out of shared caches, what each host refuses or serves, the one script PHP-FPM runs.
     *
     * @return iterable<string, array{string}>
     */
    public static function securityRules(): iterable
    {
        $seen = [];
        foreach (explode("\n", self::read('Caddyfile')) as $line) {
            $rule = trim($line);
            if (isset($seen[$rule])) {
                continue;
            }
            $seen[$rule] = true;
            if (preg_match(self::SECURITY_RULE, $rule) === 1) {
                yield $rule => [$rule];
            }
        }
    }

    #[DataProvider('securityRules')]
    public function testTheProductionCaddyfileKeepsEverySecurityRule(string $rule): void
    {
        $production = array_map('trim', explode("\n", self::read('deploy/helm/clavia/files/Caddyfile')));

        self::assertContains($rule, $production, 'deploy/helm/clavia/files/Caddyfile lost a rule.');
    }

    /** The leftmost X-Forwarded-For entries are the client's to write: read it right to left. */
    public function testTheClientAddressIsReadRightToLeft(): void
    {
        $production = array_map('trim', explode("\n", self::read('deploy/helm/clavia/files/Caddyfile')));

        self::assertContains('trusted_proxies_strict', $production);
    }

    /** Only the internal listener marks its requests: /metrics answers nowhere else (#23). */
    public function testOnlyTheInternalListenerMarksItsRequests(): void
    {
        foreach (['Caddyfile', 'deploy/helm/clavia/files/Caddyfile'] as $path) {
            $caddyfile = self::read($path);

            self::assertSame(1, substr_count($caddyfile, 'env CLAVIA_LISTENER internal'), $path);
            self::assertSame(
                3,
                substr_count($caddyfile, 'import clavia_internal'),
                $path . ': /healthz, /metrics and /tls/ask.',
            );
            foreach (['/metrics', '/tls/ask'] as $internal) {
                $refused = substr_count($caddyfile, "handle {$internal} {\n\t\trespond 404");
                self::assertSame(2, $refused, $path . ': ' . $internal . ' on both kinds of host.');
            }
        }
    }

    /**
     * docs/design/multi-tenancy.md §6.4: every tenant's hosts follow the system tenant's rules, by the same
     * snippets, and a certificate is got on demand only for a host Clavia says some tenant has.
     */
    public function testEveryTenantsHostsAreServedByTheSameRules(): void
    {
        foreach (['Caddyfile', 'deploy/helm/clavia/files/Caddyfile'] as $path) {
            $caddyfile = self::read($path);

            foreach (['auth' => 3, 'management' => 2] as $kind => $imports) {
                self::assertSame(1, substr_count($caddyfile, "({$kind}_host) {"), $path);
                self::assertSame(
                    $imports,
                    substr_count($caddyfile, "import {$kind}_host"),
                    $path . ': the system tenant\'s site and the tenants\' (and, for auth, a custom domain).',
                );
                self::assertStringContainsString(
                    "@{$kind} host {$kind}.*.{\$CLAVIA_ROOT_DOMAIN}",
                    $caddyfile,
                    $path,
                );
            }
            self::assertStringContainsString("on_demand_tls {\n\t\task http://localhost:8081/tls/ask\n\t}", $caddyfile);
            self::assertStringContainsString('strict_sni_host on', $caddyfile, $path);
            self::assertSame(1, substr_count($caddyfile, "on_demand\n"), $path . ': the tenants\' site alone.');
        }
    }

    /**
     * docs/design/multi-tenancy-organisations.md §2, *Custom domains*: a host outside the root domain's is served with
     * the sign-in host's rules only while `CLAVIA_CUSTOM_DOMAINS` is true, Caddy reading the setting PHP reads, and
     * refused otherwise, as it was before (`404`); a certificate for one is still asked of `/tls/ask` first.
     */
    public function testACustomDomainIsServedOnlyWithTheSetting(): void
    {
        foreach (['Caddyfile', 'deploy/helm/clavia/files/Caddyfile'] as $path) {
            $caddyfile = self::read($path);

            self::assertSame(1, substr_count($caddyfile, 'import other_hosts_{$CLAVIA_CUSTOM_DOMAINS:false}'), $path);
            self::assertSame(
                "(other_hosts_true) {\n\thandle {\n\t\timport auth_host\n\t}",
                self::snippet($caddyfile, 'other_hosts_true'),
                $path,
            );
            self::assertSame(
                "(other_hosts_false) {\n\thandle {\n\t\trespond 404\n\t}",
                self::snippet($caddyfile, 'other_hosts_false'),
                $path,
            );
        }
    }

    /**
     * The dashboard serves every tenant on that tenant's own management host (clavia-dashboard#267): the tenants'
     * site routes it as the system tenant's do, through the management host's rules, and refuses it nowhere.
     */
    public function testTheDashboardServesEveryTenant(): void
    {
        foreach (['Caddyfile', 'deploy/helm/clavia/files/Caddyfile'] as $path) {
            $caddyfile = self::read($path);

            self::assertStringNotContainsString('@tenant_dashboard', $caddyfile, $path);
            self::assertMatchesRegularExpression(
                '/\t@management host management\.\*\.\{\$CLAVIA_ROOT_DOMAIN\}\n\thandle @management \{\n'
                . '(?:\t\t#[^\n]*\n)*\t\timport management_host\n\t\}\n/',
                $caddyfile,
                $path . ': the tenants\' management hosts follow the management host\'s rules alone.',
            );
            $snippet = self::snippet($caddyfile, 'management_host');
            self::assertStringContainsString('@dashboard path /dashboard /dashboard/*', $snippet, $path);
        }
    }

    /**
     * The image carries every directory the server reads when it runs: one missing is a release that
     * cannot start (a language without its catalogue is refused at boot) or cannot render a page.
     */
    public function testTheImageCarriesEveryDirectoryTheServerReads(): void
    {
        $dockerfile = self::read('docker/php/Dockerfile');

        $read = ['bin', 'config', 'migrations', 'public', 'src', 'templates', 'translations', 'docs/openapi'];
        foreach ($read as $path) {
            self::assertStringContainsString(sprintf('COPY --from=app %s ./%s', $path, $path), $dockerfile, $path);
        }
    }

    public function testThereAreSecurityRulesToCompare(): void
    {
        self::assertGreaterThan(10, iterator_count(self::securityRules()), 'The development Caddyfile changed shape.');
    }

    public function testEveryScheduledCommandRunsInBothKits(): void
    {
        $scheduler = self::read('deploy/compose/scheduler.sh');
        $values = self::read('deploy/helm/clavia/values.yaml');
        $readme = self::read('docs/PRODUCTION.md');

        foreach (self::SCHEDULED as $command) {
            self::assertStringContainsString('run ' . $command, $scheduler, $command . ' in Compose.');
            self::assertStringContainsString('command: ' . $command, $values, $command . ' in the chart.');
            self::assertStringContainsString('bin/clavia ' . $command, $readme, $command . ' in the guide.');
        }
    }

    public function testEveryPlaceThatNamesTheReleaseNamesTheSameOne(): void
    {
        /** @var array{version: string} $composer */
        $composer = json_decode(self::read('composer.json'), true, 8, JSON_THROW_ON_ERROR);
        $version = $composer['version'];
        $chart = self::read('deploy/helm/clavia/Chart.yaml');
        $compose = self::read('deploy/compose/compose.yaml');
        $env = self::read('deploy/compose/env.example');

        self::assertSame($version, Version::CURRENT, 'src/Configuration/Version.php');
        self::assertStringContainsString("\nversion: " . $version . "\n", $chart, 'The chart\'s version.');
        self::assertStringContainsString("\nappVersion: \"" . $version . "\"\n", $chart, 'The chart\'s appVersion.');
        self::assertStringContainsString('${CLAVIA_VERSION:-' . $version . '}', $compose);
        self::assertStringContainsString("CLAVIA_VERSION=" . $version . "\n", $env);
    }

    /**
     * The dashboard is released beside Clavia at its number, and may take a patch of its own in between
     * (0.13.1 beside Clavia 0.13.0): the kits default to a dashboard release of Clavia's own minor version, the
     * same one in each, and never an older patch than Clavia's.
     */
    public function testEveryKitDefaultsToADashboardOfThisMinorVersion(): void
    {
        /** @var array{version: string} $composer */
        $composer = json_decode(self::read('composer.json'), true, 8, JSON_THROW_ON_ERROR);
        $version = $composer['version'];
        $compose = self::read('deploy/compose/compose.yaml');
        $env = self::read('deploy/compose/env.example');
        $values = self::read('deploy/helm/clavia/values.yaml');
        self::assertSame(1, preg_match('/\$\{CLAVIA_DASHBOARD_VERSION:-([0-9.]+)\}/', $compose, $inCompose));
        self::assertSame(1, preg_match('/^CLAVIA_DASHBOARD_VERSION=([0-9.]+)$/m', $env, $inEnv));
        self::assertSame(1, preg_match('/clavia-dashboard\n\s+(?:#[^\n]*\n\s+)?tag: "([0-9.]*)"/', $values, $inChart));
        $dashboard = $inCompose[1];

        self::assertSame($dashboard, $inEnv[1], 'env.example names the dashboard compose.yaml does.');
        self::assertContains($inChart[1], ['', $dashboard], 'The chart names it too, or takes its appVersion.');
        self::assertSame(self::minor($version), self::minor($dashboard), 'A dashboard of Clavia\'s minor version.');
        self::assertTrue(version_compare($dashboard, $version, '>='), 'Never an older patch than Clavia\'s.');
    }

    private static function minor(string $version): string
    {
        return implode('.', array_slice(explode('.', $version), 0, 2));
    }

    /**
     * OpenFGA answers Clavia's decisions, so wherever it runs it is the same engine set up the same
     * way (docs/design/fine-grained-authorization.md §2): one pinned version, its own database, the
     * preshared key, every cache off for strongly consistent answers, no playground, nothing published.
     *
     * @return iterable<string, array{string}>
     */
    public static function composeFilesRunningOpenFga(): iterable
    {
        yield 'development' => ['docker-compose.yml'];
        yield 'end to end' => ['test/e2e/compose.yaml'];
        yield 'production' => ['deploy/compose/compose.yaml'];
    }

    #[DataProvider('composeFilesRunningOpenFga')]
    public function testOpenFgaIsSetUpAlikeWhereverItRuns(string $path): void
    {
        $services = self::services($path);
        $reference = self::services('docker-compose.yml');

        foreach (['openfga-db', 'openfga-migrate', 'openfga'] as $name) {
            self::assertArrayHasKey($name, $services, $name . ' in ' . $path);
            self::assertArrayNotHasKey('ports', $services[$name], $name . ' publishes nothing in ' . $path);
        }
        foreach (['openfga-migrate', 'openfga'] as $name) {
            // The same pinned image, whichever registry serves it: the end-to-end stack pulls Docker Hub's images
            // through Google's mirror of it (mirror.gcr.io), which CI runners are not rate-limited by.
            self::assertSame(
                $reference[$name]['image'] ?? null,
                self::fromDockerHub($services[$name]['image'] ?? null),
                $name . ' in ' . $path,
            );
        }
        self::assertSame('migrate', $services['openfga-migrate']['command'] ?? null);
        $dependsOn = $services['openfga']['depends_on'] ?? [];
        self::assertSame(
            'service_completed_successfully',
            $dependsOn['openfga-migrate']['condition'] ?? null,
            'OpenFGA starts on a migrated schema in ' . $path,
        );
        $environment = $services['openfga']['environment'] ?? [];
        foreach (
            [
                'OPENFGA_DATASTORE_ENGINE' => 'postgres',
                'OPENFGA_AUTHN_METHOD' => 'preshared',
                'OPENFGA_CHECK_QUERY_CACHE_ENABLED' => 'false',
                'OPENFGA_CHECK_ITERATOR_CACHE_ENABLED' => 'false',
                'OPENFGA_LIST_OBJECTS_ITERATOR_CACHE_ENABLED' => 'false',
                'OPENFGA_PLAYGROUND_ENABLED' => 'false',
            ] as $variable => $value
        ) {
            self::assertSame($value, $environment[$variable] ?? null, $variable . ' in ' . $path);
        }
        self::assertNotEmpty($environment['OPENFGA_AUTHN_PRESHARED_KEYS'] ?? null, 'The key, in ' . $path);
    }

    public function testTheProductionKitRunsOpenFgaOnlyWhenAskedTo(): void
    {
        $services = self::services('deploy/compose/compose.yaml');

        foreach (['openfga-db', 'openfga-migrate', 'openfga'] as $name) {
            self::assertSame(['fga'], $services[$name]['profiles'] ?? null, $name);
        }
        foreach (['php', 'scheduler'] as $name) {
            // Waited for with the profile, and no dependency without it.
            $dependsOn = $services[$name]['depends_on'] ?? [];
            self::assertFalse($dependsOn['openfga']['required'] ?? true, $name);
        }
    }

    /** A Docker Hub image as Docker Hub names it, when it is pulled through Google's mirror of it. */
    private static function fromDockerHub(?string $image): ?string
    {
        if ($image === null || !str_starts_with($image, 'mirror.gcr.io/')) {
            return $image;
        }
        $name = substr($image, strlen('mirror.gcr.io/'));

        return str_starts_with($name, 'library/') ? substr($name, strlen('library/')) : $name;
    }

    /**
     * The services of a Compose file, as far as these tests read them.
     *
     * @return array<string, array{image?: string, command?: string|list<string>, ports?: list<string>,
     *     profiles?: list<string>, environment?: array<string, string>,
     *     depends_on?: array<string, array{condition?: string, required?: bool}>}>
     */
    private static function services(string $path): array
    {
        /** @var array{services: array<string, array{image?: string, command?: string|list<string>,
         *     ports?: list<string>, profiles?: list<string>, environment?: array<string, string>,
         *     depends_on?: array<string, array{condition?: string, required?: bool}>}>} $compose */
        $compose = Yaml::parse(self::read($path));

        return $compose['services'];
    }

    /** The body of a Caddyfile snippet, `(name) { … }`, up to its closing brace at the start of a line. */
    private static function snippet(string $caddyfile, string $name): string
    {
        $start = strpos($caddyfile, '(' . $name . ") {\n");
        self::assertNotFalse($start, 'the snippet ' . $name);
        $end = strpos($caddyfile, "\n}\n", $start);
        self::assertNotFalse($end, 'the end of the snippet ' . $name);

        return substr($caddyfile, $start, $end - $start);
    }

    private static function read(string $path): string
    {
        $content = file_get_contents(self::ROOT . '/' . $path);
        self::assertIsString($content, $path);

        return $content;
    }
}
