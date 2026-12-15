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
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * docs/design/multi-tenancy.md §2: the system tenant keeps the addresses the settings named, byte
 * for byte; every other tenant's are derived from its slug.
 */
final class TenantHostsTest extends TestCase
{
    /**
     * What the settings named before tenants existed, byte for byte: the hosts, the issuer, the
     * WebAuthn origin and relying party id, the system APIs' identifiers, the SCIM base URL.
     *
     * @return iterable<string, array{array<string, string>, array<string, string>}>
     */
    public static function settingsCases(): iterable
    {
        $defaults = [
            'authHost' => 'auth.clavia.test',
            'managementHost' => 'management.clavia.test',
            'issuer' => 'https://auth.clavia.test',
            'issuerHost' => 'auth.clavia.test',
            'webauthnOrigin' => 'https://auth.clavia.test',
            'relyingPartyId' => 'auth.clavia.test',
            'managementApiAudience' => 'https://management.clavia.test/api/v1/',
            'authorizationApiAudience' => 'https://management.clavia.test/access',
            'scimBaseUrl' => 'https://management.clavia.test/scim/v2',
        ];

        yield 'the defaults' => [[], $defaults];
        yield 'an issuer with a port' => [
            ['CLAVIA_ISSUER_URL' => 'https://auth.clavia.test:8443'],
            array_replace($defaults, [
                'issuer' => 'https://auth.clavia.test:8443',
                'webauthnOrigin' => 'https://auth.clavia.test:8443',
            ]),
        ];
        yield 'an issuer on another host' => [
            ['CLAVIA_ISSUER_URL' => 'https://login.clavia.test'],
            array_replace($defaults, [
                'issuer' => 'https://login.clavia.test',
                'issuerHost' => 'login.clavia.test',
                'webauthnOrigin' => 'https://login.clavia.test',
                'relyingPartyId' => 'login.clavia.test',
            ]),
        ];
        yield 'the root domain as relying party' => [
            ['CLAVIA_WEBAUTHN_RP_ID' => 'clavia.test'],
            array_replace($defaults, ['relyingPartyId' => 'clavia.test']),
        ];
        yield 'a Management API identifier' => [
            ['CLAVIA_MANAGEMENT_API_IDENTIFIER' => 'urn:clavia:management'],
            array_replace($defaults, ['managementApiAudience' => 'urn:clavia:management']),
        ];
    }

    /**
     * @param array<string, string> $variables
     * @param array<string, string> $expected
     */
    #[DataProvider('settingsCases')]
    public function testTheSystemTenantKeepsWhatTheSettingsNamed(array $variables, array $expected): void
    {
        $settings = Settings::fromEnvironment($variables + TestEnvironment::variables());
        $hosts = TenantHosts::of(TenantIdentity::system(), InstanceAddresses::of(
            $settings->rootDomain,
            $settings->issuerUrl,
            $settings->webauthnRpId,
            $settings->managementApiIdentifier,
        ));

        self::assertSame($expected, [
            'authHost' => $hosts->authHost,
            'managementHost' => $hosts->managementHost,
            'issuer' => $hosts->issuer,
            'issuerHost' => $hosts->issuerHost,
            'webauthnOrigin' => $hosts->webauthnOrigin,
            'relyingPartyId' => $hosts->relyingPartyId,
            'managementApiAudience' => $hosts->managementApiAudience,
            'authorizationApiAudience' => $hosts->authorizationApiAudience,
            'scimBaseUrl' => $hosts->scimBaseUrl,
        ]);
        self::assertSame('https://management.clavia.test', $hosts->managementOrigin());
        self::assertSame($expected['managementApiAudience'], $hosts->managementApi()->value);
        self::assertSame($expected['authorizationApiAudience'], $hosts->authorizationApi()->value);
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
        self::assertSame('auth.acme.clavia.test', $hosts->issuerHost);
        self::assertSame('https://auth.acme.clavia.test:8443', $hosts->webauthnOrigin);
        self::assertSame('auth.acme.clavia.test', $hosts->relyingPartyId, 'Never a parent another tenant shares.');
        self::assertSame('https://management.acme.clavia.test/api/v1/', $hosts->managementApiAudience);
        self::assertSame('https://management.acme.clavia.test/access', $hosts->authorizationApiAudience);
        self::assertSame('https://management.acme.clavia.test/scim/v2', $hosts->scimBaseUrl);
        self::assertSame('https://management.acme.clavia.test', $hosts->managementOrigin());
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
