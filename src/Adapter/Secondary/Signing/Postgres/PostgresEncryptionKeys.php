<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\Postgres;

use Clavia\Adapter\Secondary\Persistence\PhpDb\Database;
use Clavia\Adapter\Secondary\Persistence\PhpDb\Timestamp;
use Clavia\Application\Port\DecryptionFailed;
use Clavia\Application\Port\EncryptionKeys;
use Clavia\Application\Port\SecretCipher;
use Clavia\Domain\Shared\Clock;
use Throwable;

/**
 * The `postgres` backend's {@see EncryptionKeys}: keys kept, sealed, in `oidc_encryption_keys`.
 *
 * {@see decryptKey()} is the one place that opens an encryption key's private half. It does so for one content key,
 * only for a key that still decrypts at that moment (active, next, or retired within its grace), and lets go of it when
 * it returns. RSA-OAEP-256 is RSAES-OAEP with SHA-256 and MGF1-SHA-256 (RFC 7518 §4.3), which OpenSSL takes as the
 * digest of OAEP padding.
 */
final readonly class PostgresEncryptionKeys implements EncryptionKeys
{
    public function __construct(
        private Database $database,
        private SecretCipher $cipher,
        private Clock $clock,
    ) {
    }

    #[\Override]
    public function publicKeys(): array
    {
        $published = [];
        foreach (
            $this->database->fetchAll(
                'SELECT ' . EncryptionKeyRow::COLUMNS
                . " FROM oidc_encryption_keys WHERE tenant_id = :tenant AND status IN ('active', 'next') "
                . EncryptionKeyRow::PUBLISHED_ORDER,
            ) as $row
        ) {
            $published[] = EncryptionKeyRow::hydrate($row)->publicJwk;
        }

        return $published;
    }

    #[\Override]
    public function decryptKey(string $kid, string $encryptedKey): string
    {
        $refused = new DecryptionFailed('The content key does not decrypt.');
        /** @var string|null $sealed */
        $sealed = $this->database->fetchValue(
            <<<'SQL'
                SELECT private_key_encrypted FROM oidc_encryption_keys
                WHERE tenant_id = :tenant AND kid = :kid AND (status IN ('active', 'next') OR decrypts_until > :now)
                SQL,
            ['kid' => $kid, 'now' => Timestamp::toDatabase($this->clock->now())],
        );
        if ($sealed === null || $sealed === '') {
            throw $refused;
        }
        try {
            // The context names this key: a ciphertext copied from another row, or a signing key's, fails here.
            $key = openssl_pkey_get_private($this->cipher->decrypt($sealed, EncryptionKeyRow::context($kid)));
        } catch (Throwable) {
            throw $refused;
        }
        if (
            $key === false
            || ! openssl_private_decrypt($encryptedKey, $decrypted, $key, OPENSSL_PKCS1_OAEP_PADDING, 'sha256')
            || $decrypted === ''
        ) {
            throw $refused;
        }

        return $decrypted;
    }
}
