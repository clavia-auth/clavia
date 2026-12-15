<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\PageRequest;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantRepository;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\SeededRandomSource;
use PHPUnit\Framework\Attributes\Test;

/**
 * What every {@see TenantRepository} must do, run against the double and PostgreSQL.
 */
trait TenantRepositoryContract
{
    abstract protected function tenants(): TenantRepository;

    #[Test]
    public function aTenantIsFoundByItsSlug(): void
    {
        $tenant = Tenant::create(
            TenantSlug::fromString('acme-reports'),
            TenantName::fromString('Acme Reports'),
            new FrozenClock('2026-12-15T10:00:00.123456Z'),
            new SeededRandomSource(479),
        );

        $this->tenants()->add($tenant);

        $found = $this->tenants()->bySlug(TenantSlug::fromString('acme-reports'));
        self::assertNotNull($found);
        self::assertTrue($found->id->equals($tenant->id));
        self::assertSame('acme-reports', $found->slug?->value);
        self::assertSame('Acme Reports', $found->name->value);
        self::assertEquals($tenant->createdAt, $found->createdAt);
        self::assertFalse($found->isSystem());
    }

    #[Test]
    public function aSlugNoTenantHasFindsNothing(): void
    {
        self::assertNull($this->tenants()->bySlug(TenantSlug::fromString('nobody-here')));
    }

    #[Test]
    public function twoTenantsNeverShareASlug(): void
    {
        $clock = new FrozenClock();
        $slug = TenantSlug::fromString('acme');
        $this->tenants()->add(Tenant::create($slug, TenantName::fromString('Acme'), $clock, new SeededRandomSource(1)));

        $this->expectException(AlreadyExists::class);
        $this->tenants()->add(
            Tenant::create($slug, TenantName::fromString('Acme bis'), $clock, new SeededRandomSource(2)),
        );
    }

    #[Test]
    public function tenantsAreListedNewestFirstTheSystemTenantIncludedAndSearched(): void
    {
        $older = Tenant::create(
            TenantSlug::fromString('acme-reports'),
            TenantName::fromString('Acme Reports'),
            new FrozenClock('2030-01-15T10:00:00Z'),
            new SeededRandomSource(1),
        );
        $newer = Tenant::create(
            TenantSlug::fromString('globex'),
            TenantName::fromString('Globex'),
            new FrozenClock('2030-02-15T10:00:00Z'),
            new SeededRandomSource(2),
        );
        $this->tenants()->add($older);
        $this->tenants()->add($newer);

        $all = $this->tenants()->page(PageRequest::of(1, 10));
        self::assertSame(3, $all->total);
        self::assertSame(['globex', 'acme-reports', null], array_map(
            static fn (Tenant $tenant): ?string => $tenant->slug?->value,
            $all->items,
        ));
        self::assertTrue($all->items[2]->isSystem());

        $searched = $this->tenants()->page(PageRequest::of(1, 10, 'REPORTS'));
        $slugs = array_map(static fn (Tenant $t): ?string => $t->slug?->value, $searched->items);
        self::assertSame(['acme-reports'], $slugs);
        $among = $this->tenants()->page(PageRequest::of(1, 10), [$newer->id, TenantId::system()]);
        self::assertSame(2, $among->total);
    }

    #[Test]
    public function everyTenantsIdentityIsListedById(): void
    {
        foreach (['globex', 'acme-reports', 'initech'] as $seed => $slug) {
            $this->tenants()->add(Tenant::create(
                TenantSlug::fromString($slug),
                TenantName::fromString(ucfirst($slug)),
                new FrozenClock(),
                new SeededRandomSource($seed + 10),
            ));
        }

        $identities = $this->tenants()->identities();

        self::assertCount(4, $identities);
        $ids = array_map(static fn (TenantIdentity $tenant): string => $tenant->id->value, $identities);
        $sorted = $ids;
        sort($sorted);
        self::assertSame($sorted, $ids);
        self::assertTrue($identities[0]->isSystem(), "The system tenant's id is the least.");
        $slugs = array_map(static fn (TenantIdentity $tenant): ?string => $tenant->slug?->value, $identities);
        sort($slugs);
        self::assertSame([null, 'acme-reports', 'globex', 'initech'], $slugs);
    }

    #[Test]
    public function aTenantIsRenamedFoundByIdAndDeletedButNeverTheSystemOne(): void
    {
        $tenant = Tenant::create(
            TenantSlug::fromString('acme'),
            TenantName::fromString('Acme'),
            new FrozenClock(),
            new SeededRandomSource(7),
        );
        $this->tenants()->add($tenant);

        $this->tenants()->save($tenant->renamed(TenantName::fromString('Acme Reports')));
        self::assertSame('Acme Reports', $this->tenants()->find($tenant->id)?->name->value);
        self::assertSame('acme', $this->tenants()->find($tenant->id)?->slug?->value, 'The slug never changes.');

        $this->tenants()->delete($tenant->id);
        $this->tenants()->delete(TenantId::system());
        self::assertNull($this->tenants()->find($tenant->id));
        self::assertNull($this->tenants()->bySlug(TenantSlug::fromString('acme')));
        self::assertTrue($this->tenants()->find(TenantId::system())?->isSystem() ?? false);
    }
}
