<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing;

use Clavia\Application\Port\EncryptionKeyStore;
use Clavia\Application\Port\KeysAtTheProvider;
use Clavia\Application\Tenancy\KeyCustody;
use Clavia\Domain\Oidc\EncryptionKey;
use DateTimeImmutable;

/**
 * The encryption keys this server keeps, on a remote backend: every tenant's but the system one's, which
 * the provider keeps ({@see KeyCustody}). Each call for those is refused before the store is touched.
 */
final readonly class CustodialEncryptionKeyStore implements EncryptionKeyStore
{
    public function __construct(private EncryptionKeyStore $store, private KeyCustody $custody)
    {
    }

    #[\Override]
    public function create(DateTimeImmutable $now): EncryptionKey
    {
        return $this->store()->create($now);
    }

    #[\Override]
    public function prepare(DateTimeImmutable $now): EncryptionKey
    {
        return $this->store()->prepare($now);
    }

    #[\Override]
    public function lockActive(): ?EncryptionKey
    {
        return $this->store()->lockActive();
    }

    #[\Override]
    public function lockNext(): ?EncryptionKey
    {
        return $this->store()->lockNext();
    }

    #[\Override]
    public function save(EncryptionKey $key): void
    {
        $this->store()->save($key);
    }

    #[\Override]
    public function all(): array
    {
        return $this->store()->all();
    }

    private function store(): EncryptionKeyStore
    {
        return $this->custody->keepsEncryptionKeys() ? $this->store : throw new KeysAtTheProvider(
            'CLAVIA_SIGNING_BACKEND keeps the encryption keys at the provider: create and rotate them there, and name '
            . 'them with the CLAVIA_ENCRYPTION_*_KEY_REF settings. Only tenants other than the system one keep keys '
            . 'this server manages.',
        );
    }
}
