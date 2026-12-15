<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

/**
 * Who keeps the keys of the tenant in scope (docs/design/multi-tenancy.md §2, *Signing, encryption and
 * SAML keys*): this server, which makes, rotates and revokes them, or a provider, where an operator does.
 *
 * A remote backend's key references are settings, one set per instance, so the provider keeps the
 * system tenant's keys alone; every other tenant's are this server's, in its own rows, whatever the
 * backend. Asked at each use, never once when a service is built: a console command is built before it
 * enters its tenant, and a worker takes several in turn.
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
        private bool $signingKeysAtProvider,
        private bool $samlKeysAtProvider,
    ) {
    }

    /**
     * Whether this server keeps the tenant in scope's signing and encryption keys.
     *
     * @throws NoTenantInScope
     */
    public function keepsSigningKeys(): bool
    {
        return ! $this->signingKeysAtProvider || ! $this->scope->current()->isSystem();
    }

    /**
     * Whether this server keeps the tenant in scope's SAML service provider keys.
     *
     * @throws NoTenantInScope
     */
    public function keepsSamlKeys(): bool
    {
        return ! $this->samlKeysAtProvider || ! $this->scope->current()->isSystem();
    }
}
