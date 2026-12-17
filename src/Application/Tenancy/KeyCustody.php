<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Domain\Tenancy\KeyUsage;
use Clavia\Domain\Tenancy\TenantKeyReferenceRepository;

/**
 * Who keeps the keys of the tenant in scope (docs/design/multi-tenancy.md §2, *Signing, encryption and
 * SAML keys*; docs/design/multi-tenancy-organisations.md §2, *Keys for tenants other than the system one*): this
 * server, which makes, rotates and revokes them, or a provider, where an operator does.
 *
 * The system tenant's are the provider's when its backend is one, named by the settings. Every other tenant's are
 * this server's, in its own rows, unless the system tenant's operators named that tenant's keys of the usage at the
 * provider (`tenant_key_references`). Asked at each use, never once when a service is built: a console command is
 * built before it enters its tenant, and a worker takes several in turn.
 */
final readonly class KeyCustody
{
    /**
     * @param bool $signingKeysAtProvider Whether `CLAVIA_SIGNING_BACKEND` is a provider (the signing and the
     *                                    encryption keys alike).
     * @param bool $samlKeysAtProvider    Whether `CLAVIA_SAML_KEY_BACKEND` is one.
     */
    public function __construct(
        private TenantScope $scope,
        private TenantKeyReferenceRepository $references,
        private bool $signingKeysAtProvider,
        private bool $samlKeysAtProvider,
    ) {
    }

    /**
     * Whether this server keeps the tenant in scope's signing keys.
     *
     * @throws NoTenantInScope
     */
    public function keepsSigningKeys(): bool
    {
        return $this->keeps(KeyUsage::Signing, $this->signingKeysAtProvider);
    }

    /**
     * Whether this server keeps the tenant in scope's encryption keys, those request objects are encrypted to.
     *
     * @throws NoTenantInScope
     */
    public function keepsEncryptionKeys(): bool
    {
        return $this->keeps(KeyUsage::Encryption, $this->signingKeysAtProvider);
    }

    /**
     * Whether this server keeps the tenant in scope's SAML service provider keys, a pair.
     *
     * @throws NoTenantInScope
     */
    public function keepsSamlKeys(): bool
    {
        return $this->keeps(KeyUsage::SamlSigning, $this->samlKeysAtProvider);
    }

    private function keeps(KeyUsage $usage, bool $backendIsAProvider): bool
    {
        if (! $backendIsAProvider) {
            return true;
        }
        $tenant = $this->scope->current();

        return ! $tenant->isSystem() && $this->references->of($tenant->id)->for($usage) === null;
    }
}
