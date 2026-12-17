<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\E2e\Context;

use RuntimeException;

/**
 * The custom domains' zone the stack's DNS serves (`Stack::CUSTOMER_ZONE`), as its owner edits it: a `TXT` record
 * published or withdrawn by rewriting the file, its serial moved, which the DNS reads again within a second.
 */
final readonly class Zone
{
    public function __construct(private Stack $stack)
    {
    }

    /** Publish a `TXT` record at `$name`, a name under the zone. */
    public function publish(string $name, string $value): void
    {
        Check::matches('/^[A-Za-z0-9=_-]+$/D', $value, 'A record value of the zone\'s own alphabet.');
        $this->write([...$this->records(), sprintf('%s IN TXT "%s"', $this->label($name), $value)]);
    }

    /** Withdraw every `TXT` record at `$name`. */
    public function withdraw(string $name): void
    {
        $label = $this->label($name);
        $this->write(array_values(array_filter(
            $this->records(),
            static fn (string $record): bool => ! str_starts_with($record, $label . ' '),
        )));
    }

    /** The name relative to the zone's origin. */
    private function label(string $name): string
    {
        $suffix = '.' . Stack::CUSTOMER_ZONE;
        Check::that(str_ends_with($name, $suffix), sprintf('%s is not under %s.', $name, Stack::CUSTOMER_ZONE));
        $label = substr($name, 0, -strlen($suffix));
        Check::matches('/^[a-z0-9_-]+(\.[a-z0-9-]+)*$/D', $label, 'A name of the zone.');

        return $label;
    }

    /** @return list<string> The `TXT` records the zone holds, as written. */
    private function records(): array
    {
        $lines = file($this->stack->zoneFile(), FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            throw new RuntimeException('The zone cannot be read.');
        }

        return array_values(array_filter($lines, static fn (string $line): bool => str_contains($line, ' IN TXT ')));
    }

    /**
     * The whole zone written again, under a new serial (RFC 1035 §3.3.13: the DNS reloads a zone whose serial grew),
     * by a rename, so the DNS never reads half of it.
     *
     * @param list<string> $records
     */
    private function write(array $records): void
    {
        $zone = Stack::CUSTOMER_ZONE;
        // Tenths of a second since 2023, within the 32 bits a serial holds until 2036.
        $serial = (int) ((microtime(true) - 1_700_000_000.0) * 10.0);
        $text = sprintf(
            "\$ORIGIN %s.\n\$TTL 1\n@ IN SOA ns.%s. hostmaster.%s. %d 1 1 1 1\n@ IN NS ns.%s.\nns IN A 198.18.53.2\n",
            $zone,
            $zone,
            $zone,
            $serial,
            $zone,
        ) . implode("\n", $records) . "\n";
        $file = $this->stack->zoneFile();
        $draft = $file . '.draft';
        if (file_put_contents($draft, $text) === false || ! rename($draft, $file)) {
            throw new RuntimeException('The zone cannot be written.');
        }
        // The DNS reads it again within a second (Corefile, `reload 1s`).
        usleep(2_500_000);
    }
}
