<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Tenancy;

use Clavia\Configuration\Settings;
use Clavia\Domain\Tenancy\InstanceAddresses;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantHosts;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\TestEnvironment;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

/**
 * docs/design/multi-tenancy.md §2: the system tenant keeps the addresses the settings named, byte
 * for byte; every other tenant's are derived from its slug.
 */
final class TenantHostsTest extends TestCase
{
    /** @return list<array<string, string>> */
    public static function settingsCases(): array
    {
        return [
            [],
            ['CLAVIA_ISSUER_URL' => 'https://auth.clavia.test:8443'],
            ['CLAVIA_WEBAUTHN_RP_ID' => 'clavia.test'],
            ['CLAVIA_MANAGEMENT_API_IDENTIFIER' => 'urn:clavia:management'],
        ];
    }

    public function testTheSystemTenantKeepsWhatTheSettingsNamed(): void
    {
        foreach (self::settingsCases() as $variables) {
            $settings = Settings::fromEnvironment($variables + TestEnvironment::variables());
            $hosts = TenantHosts::of(TenantIdentity::system(), InstanceAddresses::of(
                $settings->rootDomain,
                $settings->issuer(),
                $settings->webauthnRpId,
                $settings->managementApiIdentifier,
            ));

            self::assertSame($settings->authHost(), $hosts->authHost);
            self::assertSame($settings->managementHost(), $hosts->managementHost);
            self::assertSame($settings->issuer(), $hosts->issuer);
            self::assertSame($settings->webauthnOrigin(), $hosts->webauthnOrigin);
            self::assertSame($settings->webauthnRpId, $hosts->relyingPartyId);
            self::assertSame($settings->managementApiAudience(), $hosts->managementApiAudience);
            self::assertSame($settings->authorizationApiAudience(), $hosts->authorizationApiAudience);
            self::assertSame($settings->scimBaseUrl(), $hosts->scimBaseUrl);
        }
    }

    public function testAnotherTenantsAddressesAreItsSlugs(): void
    {
        $acme = TenantIdentity::of(
            TenantId::fromString('6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b'),
            TenantSlug::fromString('acme'),
        );
        $instance = InstanceAddresses::of(
            'clavia.test',
            'https://auth.clavia.test:8443',
            'clavia.test',
            'urn:clavia:management',
        );

        $hosts = TenantHosts::of($acme, $instance);

        self::assertSame('auth.acme.clavia.test', $hosts->authHost);
        self::assertSame('management.acme.clavia.test', $hosts->managementHost);
        self::assertSame('https://auth.acme.clavia.test:8443', $hosts->issuer, 'The system issuer\'s scheme and port.');
        self::assertSame('https://auth.acme.clavia.test:8443', $hosts->webauthnOrigin);
        self::assertSame('auth.acme.clavia.test', $hosts->relyingPartyId, 'Never a parent another tenant shares.');
        self::assertSame('https://management.acme.clavia.test/api/v1/', $hosts->managementApiAudience);
        self::assertSame('https://management.acme.clavia.test/access', $hosts->authorizationApiAudience);
        self::assertSame('https://management.acme.clavia.test/scim/v2', $hosts->scimBaseUrl);
    }

    public function testOnlyTheSystemTenantHasNoSlug(): void
    {
        $tenant = Tenant::create(
            TenantSlug::fromString('acme'),
            TenantName::fromString('Acme'),
            new FrozenClock(),
            new SeededRandomSource(),
        );
        self::assertFalse($tenant->isSystem());
        self::assertSame('acme', $tenant->identity()->slug?->value);
        self::assertTrue(TenantIdentity::system()->isSystem());
        self::assertTrue(TenantIdentity::system()->id->isSystem());

        $this->expectException(InvalidArgumentException::class);
        TenantIdentity::of(TenantId::system(), TenantSlug::fromString('acme'));
    }

    public function testStorageCannotGiveTheSystemTenantASlugNorAnotherNone(): void
    {
        $at = new FrozenClock()->now();
        $contradictions = [
            [TenantId::system(), TenantSlug::fromString('acme')],
            [TenantId::fromString('6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b'), null],
        ];
        $restored = [];
        foreach ($contradictions as $index => [$id, $slug]) {
            try {
                Tenant::restore($id, $slug, TenantName::fromString('Acme'), $at);
                $restored[] = $index;
            } catch (InvalidArgumentException) {
            }
        }
        self::assertSame([], $restored, 'A slug for the system tenant, none for another.');
        self::assertTrue(Tenant::restore(TenantId::system(), null, TenantName::fromString('System'), $at)->isSystem());
    }
}
