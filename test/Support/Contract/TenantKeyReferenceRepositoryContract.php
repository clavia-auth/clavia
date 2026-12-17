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
use Clavia\Domain\Tenancy\KeyReferences;
use Clavia\Domain\Tenancy\KeyUsage;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantKeyReferenceRepository;
use PHPUnit\Framework\Attributes\Test;
use Throwable;

/**
 * What every {@see TenantKeyReferenceRepository} does, the double's and PostgreSQL's alike (docs/design/multi-tenancy-
 * organisations.md §2, §7 rule 6): written from the system tenant's scope alone, read by the tenant they are, and a
 * reference names one tenant's key across the instance.
 */
trait TenantKeyReferenceRepositoryContract
{
    abstract protected function tenantKeyReferences(): TenantKeyReferenceRepository;

    abstract protected function isolationScope(): TenantScope;

    abstract protected function aTenant(string $slug): TenantIdentity;

    #[Test]
    public function aTenantsKeysAreReplacedUsageByUsage(): void
    {
        $acme = $this->aTenant('acme');
        $repository = $this->tenantKeyReferences();
        $signing = KeyReferences::of(KeyUsage::Signing, 'arn:active', 'arn:next', ['arn:old', 'arn:older']);
        $repository->replace($acme->id, KeyUsage::Signing, $signing);
        $repository->replace(
            $acme->id,
            KeyUsage::Encryption,
            KeyReferences::of(KeyUsage::Encryption, 'arn:encrypts', null, []),
        );

        $kept = $repository->of($acme->id);
        self::assertSame([KeyUsage::Signing, KeyUsage::Encryption], $kept->usages());
        self::assertTrue($kept->for(KeyUsage::Signing)?->equals($signing));
        self::assertSame(['arn:old', 'arn:older'], $kept->for(KeyUsage::Signing)?->retired);
        self::assertNull($kept->for(KeyUsage::SamlSigning));

        $rotated = KeyReferences::of(KeyUsage::Signing, 'arn:next', null, ['arn:active', 'arn:old']);
        $repository->replace($acme->id, KeyUsage::Signing, $rotated);
        self::assertTrue($repository->of($acme->id)->for(KeyUsage::Signing)?->equals($rotated));
        self::assertSame('arn:encrypts', $repository->of($acme->id)->for(KeyUsage::Encryption)?->active);
    }

    #[Test]
    public function aReferenceNamesOneTenantsKey(): void
    {
        $acme = $this->aTenant('acme');
        $globex = $this->aTenant('globex');
        $repository = $this->tenantKeyReferences();
        $repository->replace(
            $acme->id,
            KeyUsage::Signing,
            KeyReferences::of(KeyUsage::Signing, 'arn:acme', null, ['arn:shared']),
        );

        try {
            $repository->replace(
                $globex->id,
                KeyUsage::Signing,
                KeyReferences::of(KeyUsage::Signing, 'arn:shared', null, []),
            );
            self::fail('A reference another tenant holds is refused.');
        } catch (AlreadyExists) {
            self::assertNull($repository->of($globex->id)->for(KeyUsage::Signing));
        }
    }

    #[Test]
    public function aTenantReadsItsOwnKeysAndWritesNone(): void
    {
        $acme = $this->aTenant('acme');
        $globex = $this->aTenant('globex');
        $repository = $this->tenantKeyReferences();
        $repository->replace(
            $acme->id,
            KeyUsage::Signing,
            KeyReferences::of(KeyUsage::Signing, 'arn:acme', null, []),
        );

        $this->isolationScope()->within($acme, function () use ($repository, $acme): void {
            self::assertSame('arn:acme', $repository->of($acme->id)->for(KeyUsage::Signing)?->active);
        });
        $this->isolationScope()->within($globex, function () use ($repository, $acme, $globex): void {
            self::assertSame([], $repository->of($acme->id)->usages(), 'Another tenant\'s keys are not read.');
            try {
                $repository->replace(
                    $globex->id,
                    KeyUsage::Signing,
                    KeyReferences::of(KeyUsage::Signing, 'arn:globex', null, []),
                );
                self::fail('A tenant names no key of its own.');
            } catch (Throwable) {
                self::assertTrue(true);
            }
        });
    }
}
