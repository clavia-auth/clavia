<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

use Clavia\Domain\Oidc\EncryptionKey;
use DateTimeImmutable;

/**
 * The encryption keys of a backend whose keys this server makes itself, `postgres`
 * (docs/design/encrypted-request-objects.md §4), for managing their lifecycle: creation, rotation, listing. A KMS has
 * no such store: there, the keys are the provider's, named by reference (#396).
 *
 * Nothing here returns private key material, sealed or not: the store makes the key pair and keeps the private half,
 * and only {@see EncryptionKeys::decryptKey()} ever opens it.
 */
interface EncryptionKeyStore
{
    /**
     * Make a key pair, keep its private half sealed, and record it as the active key. Runs inside a transaction that
     * holds the lock of {@see lockActive()} and found none, or retired it: at most one key is ever active.
     *
     * @throws EncryptionUnavailable When the private half cannot be sealed: it is then not stored at all.
     */
    public function create(DateTimeImmutable $now): EncryptionKey;

    /**
     * Make a key pair, keep its private half sealed, and record it as the next key: published, so clients can encrypt
     * to it ahead of a rotation. Runs inside a transaction that holds the lock of {@see lockNext()} and found none.
     *
     * @throws EncryptionUnavailable As {@see create()}.
     */
    public function prepare(DateTimeImmutable $now): EncryptionKey;

    /** The active key, locked until the surrounding transaction ends. Refuses to run outside a transaction. */
    public function lockActive(): ?EncryptionKey;

    /** The next key, locked until the surrounding transaction ends. Refuses to run outside a transaction. */
    public function lockNext(): ?EncryptionKey;

    /** Record a status change of a key this store returned. */
    public function save(EncryptionKey $key): void;

    /**
     * Every key, in the order the rotation moves them: the next key, the active one, then the retired ones, newest
     * first.
     *
     * @return list<EncryptionKey>
     */
    public function all(): array;
}
