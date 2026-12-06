<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Clients\Registration;

/**
 * What a registration count is kept under for a client address (docs/design/open-client-registration.md
 * §2): an IPv4 address as it is, an IPv6 address as its /64. A single IPv6 host usually holds a whole /64
 * and may rotate through it at will (RFC 7421): counting addresses there would count nothing.
 *
 * An IPv6 address that carries an IPv4 one is that IPv4 address: IPv4-mapped (`::ffff:0:0/96`, what a
 * dual-stack socket reports), IPv4-compatible (`::/96`) and the NAT64 well-known prefix
 * (`64:ff9b::/96`, RFC 6052). Their /64 would put every IPv4 client in one count.
 */
final class RegistrationAddress
{
    private function __construct()
    {
    }

    public static function of(string $clientAddress): string
    {
        if (filter_var($clientAddress, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
            return $clientAddress;
        }
        $packed = inet_pton($clientAddress);
        if ($packed === false) {
            return $clientAddress;
        }
        $prefix = substr($packed, 0, 12);
        if (
            $prefix === str_repeat("\0", 10) . "\xff\xff"
            || $prefix === str_repeat("\0", 12)
            || $prefix === "\x00\x64\xff\x9b" . str_repeat("\0", 8)
        ) {
            return (string) inet_ntop(substr($packed, 12));
        }

        return bin2hex(substr($packed, 0, 8)) . '::/64';
    }
}
