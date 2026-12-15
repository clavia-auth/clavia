<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing;

use Clavia\Application\Port\EncryptionKeys;
use Clavia\Application\Tenancy\TenantScope;

/**
 * The encryption keys of the tenant in scope, as {@see PerTenantTokenSigner} chooses its signer: the
 * configured backend's for the system tenant, `postgres` for every other. Built only with a remote backend.
 */
final readonly class PerTenantEncryptionKeys implements EncryptionKeys
{
    public function __construct(
        private TenantScope $scope,
        private EncryptionKeys $system,
        private EncryptionKeys $tenants,
    ) {
    }

    #[\Override]
    public function publicKeys(): array
    {
        return $this->keys()->publicKeys();
    }

    #[\Override]
    public function decryptKey(string $kid, string $encryptedKey): string
    {
        return $this->keys()->decryptKey($kid, $encryptedKey);
    }

    private function keys(): EncryptionKeys
    {
        return $this->scope->current()->isSystem() ? $this->system : $this->tenants;
    }
}
