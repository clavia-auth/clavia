<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Tenancy;

use Clavia\Application\Authentication\Passkey\RelyingParties;
use Clavia\Application\Oidc\Discovery\ProviderMetadata;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Shared\ScopeSet;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\TestTenancy;
use PHPUnit\Framework\TestCase;

/**
 * docs/design/multi-tenancy.md §4, slice 2: a service is built once and shared by every tenant a
 * worker or the console takes in turn, so it reads its tenant's addresses when it needs them, never
 * once when it is built.
 */
final class HostsFromTheScopeTest extends TestCase
{
    public function testOneServiceAnswersForTheTenantInScopeEachTime(): void
    {
        $scope = TestTenancy::scope();
        $metadata = new ProviderMetadata(
            $scope,
            ScopeSet::fromString('openid'),
            [GrantType::AuthorizationCode],
            [ClientAuthMethod::ClientSecretBasic],
            [SigningAlgorithm::RS256],
        );
        $relyingParties = new RelyingParties($scope, 'Clavia');
        $acme = TenantIdentity::of(
            TenantId::fromString('6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b'),
            TenantSlug::fromString('acme'),
        );

        $asked = static fn (): array => [
            $metadata->toArray()['issuer'],
            $metadata->toArray()['token_endpoint'],
            $relyingParties->current()->id,
            $relyingParties->current()->origin,
        ];

        self::assertSame(
            [
                'https://auth.clavia.test',
                'https://auth.clavia.test/oauth2/token',
                'auth.clavia.test',
                'https://auth.clavia.test',
            ],
            $scope->within(TenantIdentity::system(), $asked),
        );
        self::assertSame(
            [
                'https://auth.acme.clavia.test',
                'https://auth.acme.clavia.test/oauth2/token',
                'auth.acme.clavia.test',
                'https://auth.acme.clavia.test',
            ],
            $scope->within($acme, $asked),
        );
    }
}
