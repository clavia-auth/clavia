<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing;

use Clavia\Adapter\Secondary\Signing\Remote\TenantProviderKeys;
use Clavia\Application\Port\SigningKeyReference;
use Clavia\Application\Port\TokenSigner;
use Clavia\Application\Tenancy\TenantScope;

/**
 * The signer of the tenant in scope (docs/design/multi-tenancy.md §2, *Signing, encryption and SAML keys*):
 * the system tenant's is the configured backend (`CLAVIA_SIGNING_BACKEND`, the `*_KEY_REF` settings);
 * another tenant's the keys the system tenant's operators named for it at the same provider
 * (`tenant_key_references`, docs/design/multi-tenancy-organisations.md §5.5), or else `postgres`, its keys in its
 * own rows. Built only when the configured backend is a remote one: with `postgres`, one signer already keeps each
 * tenant's keys apart.
 *
 * Asked at each call, never kept: a service is shared by every tenant a worker or the console takes in turn.
 */
final readonly class PerTenantTokenSigner implements TokenSigner
{
    public function __construct(
        private TenantScope $scope,
        private TokenSigner $system,
        private TokenSigner $tenants,
        private TenantProviderKeys $provider,
    ) {
    }

    #[\Override]
    public function activeKey(): SigningKeyReference
    {
        return $this->signer()->activeKey();
    }

    #[\Override]
    public function nextKey(): ?SigningKeyReference
    {
        return $this->signer()->nextKey();
    }

    #[\Override]
    public function sign(SigningKeyReference $key, string $signingInput): string
    {
        return $this->signer()->sign($key, $signingInput);
    }

    #[\Override]
    public function signCertificate(SigningKeyReference $key, string $tbsCertificate): string
    {
        return $this->signer()->signCertificate($key, $tbsCertificate);
    }

    #[\Override]
    public function publicKeys(): array
    {
        return $this->signer()->publicKeys();
    }

    private function signer(): TokenSigner
    {
        return $this->scope->current()->isSystem()
            ? $this->system
            : $this->provider->signer() ?? $this->tenants;
    }
}
