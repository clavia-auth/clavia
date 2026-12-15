<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Saml;

use Clavia\Application\Port\KeysAtTheProvider;
use Clavia\Application\Port\Saml\ServiceProviderKeyStore;
use Clavia\Application\Tenancy\KeyCustody;
use Clavia\Domain\Connection\Saml\ServiceProviderKey;
use Clavia\Domain\Connection\Saml\ServiceProviderKeySet;
use Clavia\Domain\Connection\Saml\ServiceProviderKeyStatus;
use DateTimeImmutable;

/**
 * The SAML service provider keys this server keeps, on a remote backend: every tenant's but the system
 * one's, which the provider keeps ({@see KeyCustody}). Each call for those is refused before the store is
 * touched.
 */
final readonly class CustodialServiceProviderKeyStore implements ServiceProviderKeyStore
{
    public function __construct(private ServiceProviderKeyStore $store, private KeyCustody $custody)
    {
    }

    #[\Override]
    public function createPair(ServiceProviderKeyStatus $status, DateTimeImmutable $now): array
    {
        return $this->store()->createPair($status, $now);
    }

    #[\Override]
    public function lockAll(): ServiceProviderKeySet
    {
        return $this->store()->lockAll();
    }

    #[\Override]
    public function save(ServiceProviderKey $key): void
    {
        $this->store()->save($key);
    }

    #[\Override]
    public function delete(string $kid): void
    {
        $this->store()->delete($kid);
    }

    #[\Override]
    public function all(): ServiceProviderKeySet
    {
        return $this->store()->all();
    }

    private function store(): ServiceProviderKeyStore
    {
        return $this->custody->keepsSamlKeys() ? $this->store : throw new KeysAtTheProvider(
            'CLAVIA_SAML_KEY_BACKEND keeps the keys at the provider: create and rotate them there, and name them with '
            . 'the CLAVIA_SAML_*_KEY_REF settings. Only tenants other than the system one keep keys this server '
            . 'manages.',
        );
    }
}
