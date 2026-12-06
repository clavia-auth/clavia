<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Clients\Registration;

use Clavia\Application\Clients\Registration\RegistrationAddress;
use PHPUnit\Framework\TestCase;

/**
 * What registrations are counted under (docs/design/open-client-registration.md §2): an IPv6 host
 * holds a whole /64 (RFC 7421), so its addresses count as one.
 */
final class RegistrationAddressTest extends TestCase
{
    public function testAnIpv4AddressIsItself(): void
    {
        self::assertSame('203.0.113.7', RegistrationAddress::of('203.0.113.7'));
    }

    public function testEveryAddressOfAnIpv6Slash64IsOne(): void
    {
        $one = RegistrationAddress::of('2001:db8:1:2::1');

        self::assertSame($one, RegistrationAddress::of('2001:db8:1:2:ffff:ffff:ffff:ffff'));
        self::assertSame($one, RegistrationAddress::of('2001:0db8:0001:0002:0000:0000:0000:0042'));
        self::assertNotSame($one, RegistrationAddress::of('2001:db8:1:3::1'));
    }

    /** Their /64 would put every IPv4 client in one count. */
    public function testAnIpv6AddressCarryingAnIpv4OneIsThatIpv4Address(): void
    {
        self::assertSame('203.0.113.7', RegistrationAddress::of('::ffff:203.0.113.7'));
        self::assertSame('198.51.100.9', RegistrationAddress::of('::ffff:c633:6409'));
        self::assertSame('203.0.113.7', RegistrationAddress::of('64:ff9b::203.0.113.7'));
        self::assertNotSame(
            RegistrationAddress::of('::ffff:203.0.113.7'),
            RegistrationAddress::of('::ffff:203.0.113.8'),
        );
    }

    public function testAnythingElseIsKeptAsItIs(): void
    {
        self::assertSame('unknown', RegistrationAddress::of('unknown'));
        self::assertSame('', RegistrationAddress::of(''));
    }
}
