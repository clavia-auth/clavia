<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Port;

use Clavia\Application\Port\AddressCounter;
use Clavia\Application\Port\AttemptSubject;
use PHPUnit\Framework\TestCase;

/**
 * docs/design/multi-tenancy.md §2, *Redis*: the counters kept per client address are the instance's, each
 * named. A new one is a decision: it is added here, or it is a tenant's (`AttemptSubject::inTenant()`).
 */
final class AddressCounterTest extends TestCase
{
    public function testTheCountersPerAddressAreTheseAndNamedAsTheirKeysWere(): void
    {
        self::assertSame(
            [
                'SignIn' => 'address',
                'ClientAuthentication' => 'oauth-address',
                'DeviceUserCode' => 'device-address',
                'RequestObject' => 'request-object',
                'SignUp' => 'sign-up-address',
                'ClientRegistration' => 'client-registration-address',
                'OpenClientRegistration' => 'client-registration-open',
                'PasswordlessMail' => 'passwordless-address',
                'AccountMail' => 'account-address',
            ],
            array_column(
                array_map(static fn (AddressCounter $c): array => [$c->name, $c->value], AddressCounter::cases()),
                1,
                0,
            ),
        );
    }

    public function testACounterPerAddressIsTheInstancesAndAnyOtherATenants(): void
    {
        $address = AttemptSubject::perAddress(AddressCounter::SignIn, '203.0.113.7');
        $account = AttemptSubject::inTenant('account:jane@example.com');

        self::assertSame(['address:203.0.113.7', true], [$address->name, $address->instanceWide]);
        self::assertSame(['account:jane@example.com', false], [$account->name, $account->instanceWide]);
    }
}
