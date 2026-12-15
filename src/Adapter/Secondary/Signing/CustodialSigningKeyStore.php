<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing;

use Clavia\Application\Port\KeysAtTheProvider;
use Clavia\Application\Port\SigningKeyStore;
use Clavia\Application\Tenancy\KeyCustody;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Oidc\SigningKey;
use DateTimeImmutable;

/**
 * The signing keys this server keeps, on a remote backend: every tenant's but the system one's, which
 * the provider keeps ({@see KeyCustody}). Each call for those is refused before the store is touched.
 */
final readonly class CustodialSigningKeyStore implements SigningKeyStore
{
    public function __construct(private SigningKeyStore $store, private KeyCustody $custody)
    {
    }

    #[\Override]
    public function create(SigningAlgorithm $algorithm, DateTimeImmutable $now): SigningKey
    {
        return $this->store()->create($algorithm, $now);
    }

    #[\Override]
    public function prepare(SigningAlgorithm $algorithm, DateTimeImmutable $now): SigningKey
    {
        return $this->store()->prepare($algorithm, $now);
    }

    #[\Override]
    public function lockActive(): ?SigningKey
    {
        return $this->store()->lockActive();
    }

    #[\Override]
    public function lockNext(): ?SigningKey
    {
        return $this->store()->lockNext();
    }

    #[\Override]
    public function lockByKid(string $kid): ?SigningKey
    {
        return $this->store()->lockByKid($kid);
    }

    #[\Override]
    public function save(SigningKey $key): void
    {
        $this->store()->save($key);
    }

    #[\Override]
    public function all(): array
    {
        return $this->store()->all();
    }

    private function store(): SigningKeyStore
    {
        return $this->custody->keepsSigningKeys() ? $this->store : throw new KeysAtTheProvider(
            'CLAVIA_SIGNING_BACKEND keeps its keys at the provider: create and rotate them there, and name them with '
            . 'CLAVIA_SIGNING_KEY_REF and CLAVIA_SIGNING_RETIRED_KEY_REFS. Only tenants other than the system one '
            . 'keep keys this server manages.',
        );
    }
}
