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
use Clavia\Domain\Tenancy\Tenant;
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
}
