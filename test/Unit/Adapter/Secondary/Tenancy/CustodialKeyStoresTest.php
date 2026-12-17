<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Secondary\Tenancy;

use Clavia\Adapter\Secondary\Saml\CustodialServiceProviderKeyStore;
use Clavia\Adapter\Secondary\Signing\CustodialEncryptionKeyStore;
use Clavia\Adapter\Secondary\Signing\CustodialSigningKeyStore;
use Clavia\Application\Port\KeysAtTheProvider;
use Clavia\Application\Tenancy\KeyCustody;
use Clavia\Domain\Connection\Saml\ServiceProviderKeyStatus;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryEncryptionKeys;
use ClaviaTest\Support\Fake\InMemoryServiceProviderKeys;
use ClaviaTest\Support\Fake\InMemorySigningKeys;
use ClaviaTest\Support\Fake\InMemoryTenantKeyReferenceRepository;
use ClaviaTest\Support\TestTenancy;
use DateTimeImmutable;
use PHPUnit\Framework\TestCase;

/**
 * docs/design/multi-tenancy.md §2 (#495): on a remote backend the provider keeps the system tenant's keys,
 * which this server neither makes, reads nor changes; it keeps every other tenant's, as on `postgres`.
 */
final class CustodialKeyStoresTest extends TestCase
{
    public function testWhoKeepsATenantsKeysFollowsTheBackendAndTheTenant(): void
    {
        $scope = TestTenancy::scope();
        $asked = static fn (KeyCustody $custody): \Closure => static fn (): array => [
            $custody->keepsSigningKeys(),
            $custody->keepsSamlKeys(),
        ];
        $everything = new KeyCustody($scope, new InMemoryTenantKeyReferenceRepository(), false, false);
        $signingAtProvider = new KeyCustody($scope, new InMemoryTenantKeyReferenceRepository(), true, false);
        $samlAtProvider = new KeyCustody($scope, new InMemoryTenantKeyReferenceRepository(), false, true);

        self::assertSame([true, true], $scope->within(TenantIdentity::system(), $asked($everything)));
        self::assertSame([false, true], $scope->within(TenantIdentity::system(), $asked($signingAtProvider)));
        self::assertSame([true, false], $scope->within(TenantIdentity::system(), $asked($samlAtProvider)));
        foreach ([$everything, $signingAtProvider, $samlAtProvider] as $custody) {
            $kept = $scope->within(self::acme(), $asked($custody));
            self::assertSame([true, true], $kept, 'Another tenant\'s are here.');
        }
    }

    public function testTheStoresRefuseTheProvidersKeysAndServeEveryOtherTenants(): void
    {
        $now = new DateTimeImmutable('2026-12-15T10:00:00Z');
        $scope = TestTenancy::scope();
        $custody = new KeyCustody($scope, new InMemoryTenantKeyReferenceRepository(), true, true);
        $signing = new CustodialSigningKeyStore(new InMemorySigningKeys(new FrozenClock()), $custody);
        $encryption = new CustodialEncryptionKeyStore(new InMemoryEncryptionKeys(new FrozenClock()), $custody);
        $saml = new CustodialServiceProviderKeyStore(new InMemoryServiceProviderKeys(), $custody);
        $uses = [
            static fn (): mixed => $signing->create(SigningAlgorithm::RS256, $now),
            static fn (): mixed => $signing->all(),
            static fn (): mixed => $encryption->create($now),
            static fn (): mixed => $encryption->lockActive(),
            static fn (): mixed => $saml->createPair(ServiceProviderKeyStatus::Current, $now),
            static fn (): mixed => $saml->all(),
        ];

        foreach ($uses as $index => $use) {
            try {
                $scope->within(TenantIdentity::system(), $use);
                self::fail('Use ' . $index . ' reached the provider\'s keys.');
            } catch (KeysAtTheProvider $refused) {
                self::assertStringContainsString('at the provider', $refused->getMessage());
            }
            $scope->within(self::acme(), $use);
        }
        self::assertCount(1, $scope->within(self::acme(), $signing->all(...)));
        self::assertCount(2, $scope->within(self::acme(), $saml->all(...))->keys);
    }

    private static function acme(): TenantIdentity
    {
        return TenantIdentity::of(
            TenantId::fromString('6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b'),
            TenantSlug::fromString('acme'),
        );
    }
}
