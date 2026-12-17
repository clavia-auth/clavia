<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Dns;

use Clavia\Application\Port\DnsTxtRecords;

/**
 * `TXT` records through the system's resolver (`dns_get_record()`, PHP's own, reading `/etc/resolv.conf`): a
 * custom domain's proof (docs/design/multi-tenancy-organisations.md §5.4).
 *
 * A failure of the resolver is a warning PHP raises, which the server would turn into an exception: it is
 * answered as no record instead, as the port says, so a lookup never verifies by failing and a domain lapses
 * only when its record stays missing for days.
 */
final readonly class SystemDnsTxtRecords implements DnsTxtRecords
{
    #[\Override]
    public function at(string $name): array
    {
        set_error_handler(static fn (): bool => true);
        try {
            $records = dns_get_record($name, DNS_TXT);
        } finally {
            restore_error_handler();
        }
        if (! is_array($records)) {
            return [];
        }

        $values = [];
        foreach ($records as $record) {
            // A record is one or more character-strings of 255 bytes at most (RFC 1035 §3.3.14), read in order.
            /** @var mixed $entries */
            $entries = $record['entries'] ?? null;
            /** @var mixed $text */
            $text = $record['txt'] ?? null;
            if (is_array($entries)) {
                $values[] = implode('', array_filter($entries, is_string(...)));
            } elseif (is_string($text)) {
                $values[] = $text;
            }
        }

        return $values;
    }
}
