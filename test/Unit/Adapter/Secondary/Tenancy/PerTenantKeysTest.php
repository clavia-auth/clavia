<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Secondary\Tenancy;

use Clavia\Adapter\Secondary\Saml\PerTenantServiceProviderKeys;
use Clavia\Adapter\Secondary\Signing\PerTenantEncryptionKeys;
use Clavia\Adapter\Secondary\Signing\PerTenantTokenSigner;
use Clavia\Adapter\Secondary\Signing\Remote\TenantProviderKeys;
use Clavia\Application\Tenancy\NoTenantInScope;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Connection\Saml\ServiceProviderKeyStatus;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Tenancy\KeyReferences;
use Clavia\Domain\Tenancy\KeyUsage;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\Fake\FixedHosts;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryCertificateCache;
use ClaviaTest\Support\Fake\InMemoryEncryptionKeys;
use ClaviaTest\Support\Fake\InMemoryPublicKeyCache;
use ClaviaTest\Support\Fake\InMemoryServiceProviderKeys;
use ClaviaTest\Support\Fake\InMemorySigningKeys;
use ClaviaTest\Support\Fake\InMemoryTenantKeyReferenceRepository;
use ClaviaTest\Support\Fake\LocalProviderKeys;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\TestSigningKeys;
use ClaviaTest\Support\TestTenancy;
use DateTimeImmutable;
use PHPUnit\Framework\TestCase;

/**
 * docs/design/multi-tenancy.md §2, *Signing, encryption and SAML keys*: with a remote backend, the system
 * tenant's keys are the provider's and every other tenant's its own rows, chosen at each call.
 */
final class PerTenantKeysTest extends TestCase
{
    public function testTheSystemTenantSignsWithTheProviderAndAnotherWithItsOwnKeys(): void
    {
        $now = new DateTimeImmutable('2026-12-15T10:00:00Z');
        $provider = new InMemorySigningKeys(new FrozenClock());
        $rows = new InMemorySigningKeys(new FrozenClock());
        $providerKid = $provider->create(SigningAlgorithm::RS256, $now)->kid();
        $rowsKid = $rows->create(SigningAlgorithm::RS256, $now)->kid();
        $scope = TestTenancy::scope();
        $signer = new PerTenantTokenSigner($scope, $provider, $rows, self::atTheProvider($scope));

        $kids = static fn (): array => [$signer->activeKey()->kid, $signer->publicKeys()[0]->kid];
        self::assertSame([$providerKid, $providerKid], $scope->within(TenantIdentity::system(), $kids));
        self::assertSame([$rowsKid, $rowsKid], $scope->within(self::acme(), $kids));

        $this->expectException(NoTenantInScope::class);
        $signer->activeKey();
    }

    public function testEncryptionAndSamlKeysAreChosenAlike(): void
    {
        $now = new DateTimeImmutable('2026-12-15T10:00:00Z');
        $provider = new InMemoryEncryptionKeys(new FrozenClock());
        $rows = new InMemoryEncryptionKeys(new FrozenClock());
        $providerKid = $provider->create($now)->kid();
        $rowsKid = $rows->create($now)->kid();
        $samlProvider = new InMemoryServiceProviderKeys();
        $samlRows = new InMemoryServiceProviderKeys();
        $samlProvider->createPair(ServiceProviderKeyStatus::Current, $now);
        $scope = TestTenancy::scope();
        $encryption = new PerTenantEncryptionKeys($scope, $provider, $rows, self::atTheProvider($scope));
        $saml = new PerTenantServiceProviderKeys($scope, $samlProvider, $samlRows, self::atTheProvider($scope));

        $asked = static fn (): array => [$encryption->publicKeys()[0]->kid, count($saml->certificates()->keys)];
        self::assertSame([$providerKid, 2], $scope->within(TenantIdentity::system(), $asked));
        self::assertSame([$rowsKid, 0], $scope->within(self::acme(), $asked));
    }

    /**
     * docs/design/multi-tenancy-organisations.md §5.5: a tenant whose keys the system tenant's operators named at the
     * provider signs, decrypts and keeps its SAML pair there; another goes on with its own rows.
     */
    public function testATenantWithKeysAtTheProviderUsesThem(): void
    {
        $now = new DateTimeImmutable('2026-12-15T10:00:00Z');
        $scope = TestTenancy::scope();
        $references = new InMemoryTenantKeyReferenceRepository()->inScopeOf($scope);
        $scope->within(TenantIdentity::system(), static function () use ($references): void {
            $acme = self::acme()->id;
            $references->replace(
                $acme,
                KeyUsage::Signing,
                KeyReferences::of(KeyUsage::Signing, 'local:3', null, []),
                ['local:3' => 'k3'],
            );
            $references->replace(
                $acme,
                KeyUsage::Encryption,
                KeyReferences::of(KeyUsage::Encryption, 'local:4', null, []),
                ['local:4' => 'k4'],
            );
            $references->replace(
                $acme,
                KeyUsage::SamlSigning,
                KeyReferences::of(KeyUsage::SamlSigning, 'local:5', null, []),
                ['local:5' => 'k5'],
            );
            $references->replace(
                $acme,
                KeyUsage::SamlEncryption,
                KeyReferences::of(KeyUsage::SamlEncryption, 'local:6', null, []),
                ['local:6' => 'k6'],
            );
        });
        $provider = self::atTheProvider($scope, $references);
        $rows = new InMemorySigningKeys(new FrozenClock());
        $rowsKid = $rows->create(SigningAlgorithm::RS256, $now)->kid();
        $encryptionRows = new InMemoryEncryptionKeys(new FrozenClock());
        $encryptionRows->create($now);
        $signer = new PerTenantTokenSigner($scope, new InMemorySigningKeys(new FrozenClock()), $rows, $provider);
        $encryption = new PerTenantEncryptionKeys(
            $scope,
            new InMemoryEncryptionKeys(new FrozenClock()),
            $encryptionRows,
            $provider,
        );
        $saml = new PerTenantServiceProviderKeys(
            $scope,
            new InMemoryServiceProviderKeys(),
            new InMemoryServiceProviderKeys(),
            $provider,
        );

        $acme = $scope->within(self::acme(), static fn (): array => [
            $signer->activeKey()->kid,
            strlen($signer->sign($signer->activeKey(), 'header.payload')) > 0,
            count($encryption->publicKeys()),
            count($saml->certificates()->keys),
        ]);
        self::assertSame([TestSigningKeys::publicJwk(3)->kid, true, 1, 2], $acme);
        $globex = TenantIdentity::of(
            TenantId::fromString('7a2d3b4c-5e6f-4a70-8b8c-9d0e1f2a3b4c'),
            TenantSlug::fromString('globex'),
        );
        self::assertSame($rowsKid, $scope->within($globex, static fn (): string => $signer->activeKey()->kid));
    }

    private static function atTheProvider(
        TenantScope $scope,
        ?InMemoryTenantKeyReferenceRepository $references = null,
    ): TenantProviderKeys {
        return new TenantProviderKeys(
            $scope,
            $references ?? new InMemoryTenantKeyReferenceRepository(),
            new LocalProviderKeys(),
            new LocalProviderKeys(),
            SigningAlgorithm::RS256,
            new InMemoryPublicKeyCache(),
            new InMemoryCertificateCache(),
            new FrozenClock('2026-12-15T10:00:00Z'),
            new SeededRandomSource(519),
            FixedHosts::system(),
        );
    }

    private static function acme(): TenantIdentity
    {
        return TenantIdentity::of(
            TenantId::fromString('6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b'),
            TenantSlug::fromString('acme'),
        );
    }
}
