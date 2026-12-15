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
use Clavia\Application\Tenancy\NoTenantInScope;
use Clavia\Domain\Connection\Saml\ServiceProviderKeyStatus;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryEncryptionKeys;
use ClaviaTest\Support\Fake\InMemoryServiceProviderKeys;
use ClaviaTest\Support\Fake\InMemorySigningKeys;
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
        $signer = new PerTenantTokenSigner($scope, $provider, $rows);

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
        $encryption = new PerTenantEncryptionKeys($scope, $provider, $rows);
        $saml = new PerTenantServiceProviderKeys($scope, $samlProvider, $samlRows);

        $asked = static fn (): array => [$encryption->publicKeys()[0]->kid, count($saml->certificates()->keys)];
        self::assertSame([$providerKid, 2], $scope->within(TenantIdentity::system(), $asked));
        self::assertSame([$rowsKid, 0], $scope->within(self::acme(), $asked));
    }

    private static function acme(): TenantIdentity
    {
        return TenantIdentity::of(
            TenantId::fromString('6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b'),
            TenantSlug::fromString('acme'),
        );
    }
}
