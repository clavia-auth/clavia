<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Saml;

use Clavia\Adapter\Secondary\Signing\Remote\TenantProviderKeys;
use Clavia\Application\Port\OaepDigest;
use Clavia\Application\Port\Saml\ServiceProviderKeys;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Connection\Saml\ServiceProviderKeySet;

/**
 * The SAML service provider keys of the tenant in scope (docs/design/multi-tenancy.md §2): the configured
 * backend's (`CLAVIA_SAML_KEY_BACKEND`) for the system tenant; for another, the pair the system tenant's operators
 * named for it at the same provider (docs/design/multi-tenancy-organisations.md §5.5), or else `postgres`. Built only
 * with a remote backend.
 */
final readonly class PerTenantServiceProviderKeys implements ServiceProviderKeys
{
    public function __construct(
        private TenantScope $scope,
        private ServiceProviderKeys $system,
        private ServiceProviderKeys $tenants,
        private TenantProviderKeys $provider,
    ) {
    }

    #[\Override]
    public function certificates(): ServiceProviderKeySet
    {
        return $this->keys()->certificates();
    }

    #[\Override]
    public function sign(string $kid, string $data): string
    {
        return $this->keys()->sign($kid, $data);
    }

    #[\Override]
    public function decryptKey(string $kid, string $encryptedKey, OaepDigest $digest): string
    {
        return $this->keys()->decryptKey($kid, $encryptedKey, $digest);
    }

    private function keys(): ServiceProviderKeys
    {
        return $this->scope->current()->isSystem()
            ? $this->system
            : $this->provider->serviceProviderKeys() ?? $this->tenants;
    }
}
