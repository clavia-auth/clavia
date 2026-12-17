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
use Clavia\Domain\Tenancy\TenantId;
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
        $this->put($repository, $acme->id, KeyUsage::Signing, $signing);
        $this->put(
            $repository,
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
        $this->put($repository, $acme->id, KeyUsage::Signing, $rotated);
        self::assertTrue($repository->of($acme->id)->for(KeyUsage::Signing)?->equals($rotated));
        self::assertSame('arn:encrypts', $repository->of($acme->id)->for(KeyUsage::Encryption)?->active);
    }

    #[Test]
    public function aKeyIsOneTenantsUnderAnySpelling(): void
    {
        $acme = $this->aTenant('acme');
        $globex = $this->aTenant('globex');
        $repository = $this->tenantKeyReferences();
        $this->put($repository, $acme->id, KeyUsage::Signing, KeyReferences::of(KeyUsage::Signing, 'key-1', null, []));
        self::assertSame(['key-1' => self::thumbprintOf('key-1')], $repository->thumbprints($acme->id));

        try {
            // `arn:key-1` is another spelling of the key `key-1` names: the same thumbprint.
            $repository->replace(
                $globex->id,
                KeyUsage::Signing,
                KeyReferences::of(KeyUsage::Signing, 'arn:key-1', null, []),
                ['arn:key-1' => self::thumbprintOf('key-1')],
            );
            self::fail('A key another tenant holds is refused, however it is spelled.');
        } catch (AlreadyExists) {
            self::assertSame([], $repository->thumbprints($globex->id));
        }
    }

    #[Test]
    public function aReferenceNamesOneTenantsKey(): void
    {
        $acme = $this->aTenant('acme');
        $globex = $this->aTenant('globex');
        $repository = $this->tenantKeyReferences();
        $this->put(
            $repository,
            $acme->id,
            KeyUsage::Signing,
            KeyReferences::of(KeyUsage::Signing, 'arn:acme', null, ['arn:shared']),
        );

        try {
            $this->put(
                $repository,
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
        $this->put(
            $repository,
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
                $this->put(
                    $repository,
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

    /** Replace a usage's keys, each known by a thumbprint of its own. */
    private function put(
        TenantKeyReferenceRepository $repository,
        TenantId $tenant,
        KeyUsage $usage,
        KeyReferences $references,
    ): void {
        $repository->replace($tenant, $usage, $references, array_combine(
            $references->all(),
            array_map(self::thumbprintOf(...), $references->all()),
        ));
    }

    /** A thumbprint's shape, 43 characters of base64url, made from a name. */
    private static function thumbprintOf(string $key): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $key, true)), '+/', '-_'), '=');
    }
}
