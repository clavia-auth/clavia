<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\SecretGenerator;
use Clavia\Domain\Tenancy\CustomDomain;
use Clavia\Domain\Tenancy\CustomDomainId;
use Clavia\Domain\Tenancy\CustomDomainName;
use Clavia\Domain\Tenancy\CustomDomainRepository;
use Clavia\Domain\Tenancy\CustomDomainStatus;
use Clavia\Domain\Tenancy\TenantIdentity;
use ClaviaTest\Support\Fake\SeededRandomSource;
use DateTimeImmutable;
use LogicException;
use PHPUnit\Framework\Attributes\Test;

/**
 * What every {@see CustomDomainRepository} does, the double's and PostgreSQL's alike: each tenant's domains are
 * its own, but a domain serving is verified for one tenant of the instance at a time, and the one question
 * asked before any scope answers that tenant alone (docs/design/multi-tenancy-organisations.md §2).
 */
trait CustomDomainRepositoryContract
{
    abstract protected function customDomains(): CustomDomainRepository;

    abstract protected function isolationScope(): TenantScope;

    abstract protected function aTenant(string $slug): TenantIdentity;

    abstract protected function transactional(callable $work): mixed;

    #[Test]
    public function aCustomDomainIsAddedFoundChangedAndDeleted(): void
    {
        $domain = self::aCustomDomain('login.acme.example', 1);
        $this->customDomains()->add($domain);
        $this->customDomains()->add(self::aCustomDomain('id.acme.example', 2));

        $found = $this->customDomains()->find($domain->id);
        self::assertNotNull($found);
        self::assertSame('login.acme.example', $found->name->value);
        self::assertSame($domain->challenge, $found->challenge);
        self::assertSame(CustomDomainStatus::Pending, $found->status());
        self::assertSame(
            ['id.acme.example', 'login.acme.example'],
            array_map(static fn (CustomDomain $d): string => $d->name->value, $this->customDomains()->all()),
        );

        $verifiedAt = new DateTimeImmutable('2026-12-17T10:00:00.123456Z');
        $this->transactional(function () use ($domain, $verifiedAt): void {
            $locked = $this->customDomains()->lockForChange($domain->id);
            self::assertNotNull($locked);
            $this->customDomains()->save($locked->verified($verifiedAt));
        });
        $verified = $this->customDomains()->find($domain->id);
        self::assertNotNull($verified);
        self::assertSame(CustomDomainStatus::Verified, $verified->status());
        self::assertEquals($verifiedAt, $verified->verifiedAt);

        $failing = $verified->checked(false, $verifiedAt->modify('+1 day'));
        $this->customDomains()->save($failing);
        self::assertEquals($failing->failingSince, $this->customDomains()->find($domain->id)?->failingSince);

        $this->customDomains()->delete($domain->id);
        self::assertNull($this->customDomains()->find($domain->id));
        self::assertCount(1, $this->customDomains()->all());
    }

    #[Test]
    public function aTenantHasEachNameOnce(): void
    {
        $this->customDomains()->add(self::aCustomDomain('login.acme.example', 1));

        $this->expectException(AlreadyExists::class);
        $this->customDomains()->add(self::aCustomDomain('login.acme.example', 2));
    }

    #[Test]
    public function aCustomDomainIsLockedInsideATransactionAlone(): void
    {
        $domain = self::aCustomDomain('login.acme.example', 1);
        $this->customDomains()->add($domain);

        $this->expectException(LogicException::class);
        $this->customDomains()->lockForChange($domain->id);
    }

    #[Test]
    public function aCustomDomainIsItsTenantsAlone(): void
    {
        $acme = $this->aTenant('acme');
        $globex = $this->aTenant('globex');
        $domain = self::aCustomDomain('login.acme.example', 1);
        $this->isolationScope()->within($acme, function () use ($domain): void {
            $this->customDomains()->add($domain);
        });

        $this->isolationScope()->within($globex, function () use ($domain): void {
            self::assertNull($this->customDomains()->find($domain->id));
            self::assertSame([], $this->customDomains()->all());
            $this->customDomains()->delete($domain->id);
            // The same name is free to add: adding holds nothing.
            $this->customDomains()->add(self::aCustomDomain('login.acme.example', 2));
        });

        $this->isolationScope()->within($acme, function () use ($domain): void {
            self::assertNotNull($this->customDomains()->find($domain->id));
        });
    }

    #[Test]
    public function aVerifiedDomainServesOneTenantOfTheInstance(): void
    {
        $acme = $this->aTenant('acme');
        $globex = $this->aTenant('globex');
        $name = CustomDomainName::fromString('login.acme.example');
        $now = new DateTimeImmutable('2026-12-17T10:00:00Z');
        $acmes = self::aCustomDomain('login.acme.example', 1);
        $globexs = self::aCustomDomain('login.acme.example', 2);
        $this->isolationScope()->within($acme, fn () => $this->customDomains()->add($acmes));
        $this->isolationScope()->within($globex, fn () => $this->customDomains()->add($globexs));

        self::assertNull($this->customDomains()->tenantServedAt($name), 'A pending domain serves nobody.');

        $this->isolationScope()->within($acme, fn () => $this->customDomains()->save($acmes->verified($now)));
        self::assertSame($acme->id->value, $this->customDomains()->tenantServedAt($name)?->value);
        self::assertNull($this->customDomains()->tenantServedAt(CustomDomainName::fromString('id.acme.example')));

        $this->isolationScope()->within($globex, function () use ($globexs, $now): void {
            try {
                $this->customDomains()->save($globexs->verified($now));
                self::fail('A name serves one tenant at a time.');
            } catch (AlreadyExists) {
                self::assertSame(CustomDomainStatus::Pending, $this->customDomains()->find($globexs->id)?->status());
            }
        });

        $lapsed = $acmes->verified($now)->checked(false, $now)->checked(false, $now->modify('+7 days'));
        self::assertSame(CustomDomainStatus::Lapsed, $lapsed->status());
        $this->isolationScope()->within($acme, fn () => $this->customDomains()->save($lapsed));
        self::assertNull($this->customDomains()->tenantServedAt($name), 'A lapsed domain serves nobody.');

        $this->isolationScope()->within($globex, fn () => $this->customDomains()->save($globexs->verified($now)));
        self::assertSame($globex->id->value, $this->customDomains()->tenantServedAt($name)?->value);
    }

    private static function aCustomDomain(string $name, int $seed): CustomDomain
    {
        $random = new SeededRandomSource($seed);

        return CustomDomain::add(
            CustomDomainId::generate($random),
            CustomDomainName::fromString($name),
            new SecretGenerator($random),
            new DateTimeImmutable('2026-12-16T09:00:00Z'),
        );
    }
}
