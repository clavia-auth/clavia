<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Application\Port\AddressCounter;
use Clavia\Application\Port\AttemptCounter;
use Clavia\Application\Port\AttemptSubject;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantSlug;
use PHPUnit\Framework\Attributes\Test;

/**
 * What every {@see AttemptCounter} must do. Expiry is asserted by each implementation's
 * own test.
 */
trait AttemptCounterContract
{
    abstract protected function counter(): AttemptCounter;

    /** The scope the counter follows, entered in the system tenant's while the test runs. */
    abstract protected function counterScope(): TenantScope;

    /**
     * docs/design/multi-tenancy.md §2, *Redis*: an account is counted in its tenant, a client address in every
     * tenant, so an address's budget does not multiply with the number of tenants.
     */
    #[Test]
    public function anAccountCountsInItsTenantAndAnAddressInEveryTenant(): void
    {
        $account = AttemptSubject::inTenant('account:jane@example.com');
        $address = AttemptSubject::perAddress(AddressCounter::SignIn, '203.0.113.7');
        $this->counter()->increment($account, 900);
        $this->counter()->increment($address, 900);

        $acme = TenantIdentity::of(
            TenantId::fromString('6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b'),
            TenantSlug::fromString('acme'),
        );
        $counted = $this->counterScope()->within(
            $acme,
            fn (): array => [$this->counter()->count($account), $this->counter()->count($address)],
        );

        self::assertSame([0, 1], $counted);
        self::assertSame(AddressCounter::SignIn, AddressCounter::from('address'), 'Named as the keys always were.');
    }

    #[Test]
    public function anUnknownSubjectHasNoFailures(): void
    {
        self::assertSame(0, $this->counter()->count(AttemptSubject::inTenant('account:nobody@example.com')));
    }

    #[Test]
    public function eachFailureCountsOnceForItsOwnSubject(): void
    {
        $this->counter()->increment(AttemptSubject::inTenant('account:jane@example.com'), 900);
        $this->counter()->increment(AttemptSubject::inTenant('account:jane@example.com'), 900);
        $this->counter()->increment(AttemptSubject::perAddress(AddressCounter::SignIn, '203.0.113.7'), 900);

        self::assertSame(2, $this->counter()->count(AttemptSubject::inTenant('account:jane@example.com')));
        $address = AttemptSubject::perAddress(AddressCounter::SignIn, '203.0.113.7');
        self::assertSame(1, $this->counter()->count($address));
        self::assertSame(0, $this->counter()->count(AttemptSubject::inTenant('account:JANE@example.com')));
    }

    #[Test]
    public function resettingClearsTheNamedSubjectsAndOnlyThose(): void
    {
        $this->counter()->increment(AttemptSubject::inTenant('a'), 900);
        $this->counter()->increment(AttemptSubject::inTenant('b'), 900);
        $this->counter()->increment(AttemptSubject::inTenant('c'), 900);

        $this->counter()->reset(
            AttemptSubject::inTenant('a'),
            AttemptSubject::inTenant('b'),
            AttemptSubject::inTenant('never-counted'),
        );
        $this->counter()->reset();

        self::assertSame(0, $this->counter()->count(AttemptSubject::inTenant('a')));
        self::assertSame(0, $this->counter()->count(AttemptSubject::inTenant('b')));
        self::assertSame(1, $this->counter()->count(AttemptSubject::inTenant('c')));
    }
}
