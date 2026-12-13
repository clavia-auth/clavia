<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

use Clavia\Domain\Oidc\EncryptionJwk;

/**
 * This server's encryption keys as everything that uses them sees them (docs/design/encrypted-request-objects.md §2):
 * it **publishes** their public halves and **decrypts** a content key, and never hands out a private key, so a backend
 * that keeps its keys where they cannot be read (a KMS, #396) implements it as well as one that keeps them sealed in
 * PostgreSQL. Exactly one class per backend opens a private key: its own {@see decryptKey()}.
 */
interface EncryptionKeys
{
    /**
     * The keys clients encrypt to, for the JWKS: the active key, then the next one. Never a retired key.
     *
     * @return list<EncryptionJwk>
     *
     * @throws DecryptionFailed When a key held at a provider cannot be read.
     */
    public function publicKeys(): array;

    /**
     * The content-encryption key a client wrapped with RSA-OAEP-256 (RFC 7518 §4.3) to the key `$kid` names: tens of
     * bytes, never the object. The active and next keys decrypt, and a retired one within its grace.
     *
     * @throws DecryptionFailed Whatever went wrong, the same exception: an unknown or expired key, a key that does not
     *                          unwrap, a backend that fails. No oracle (RFC 7516 §11.5).
     */
    public function decryptKey(string $kid, string $encryptedKey): string;
}
