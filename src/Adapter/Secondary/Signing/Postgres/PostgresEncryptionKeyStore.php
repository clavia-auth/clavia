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
use Clavia\Adapter\Secondary\Persistence\PhpDb\Jsonb;
use Clavia\Adapter\Secondary\Persistence\PhpDb\Timestamp;
use Clavia\Application\Port\EncryptionKeyStore;
use Clavia\Application\Port\SecretCipher;
use Clavia\Domain\Oidc\EncryptionJwk;
use Clavia\Domain\Oidc\EncryptionKey;
use DateTimeImmutable;
use LogicException;
use RuntimeException;

/**
 * The `postgres` backend's encryption keys, in `oidc_encryption_keys` (docs/design/encrypted-request-objects.md §4).
 *
 * A key pair is generated here with OpenSSL, RSA 3072, and its private half is sealed with {@see SecretCipher} under
 * `encryption-key:<kid>` before it is written, so a database backup alone yields no key, and a ciphertext moved onto
 * another row, or a signing key's, does not open. This class writes the sealed value and never reads it back; the
 * only code that does is {@see PostgresEncryptionKeys::decryptKey()}.
 */
final readonly class PostgresEncryptionKeyStore implements EncryptionKeyStore
{
    /** NIST SP 800-57: RSA 3072 is 128-bit security, good past 2030, and what every KMS offers for OAEP. */
    public const int RSA_BITS = 3072;

    public function __construct(
        private Database $database,
        private SecretCipher $cipher,
    ) {
    }

    #[\Override]
    public function create(DateTimeImmutable $now): EncryptionKey
    {
        return $this->generate(static fn (EncryptionJwk $jwk): EncryptionKey => EncryptionKey::activate($jwk, $now));
    }

    #[\Override]
    public function prepare(DateTimeImmutable $now): EncryptionKey
    {
        return $this->generate(static fn (EncryptionJwk $jwk): EncryptionKey => EncryptionKey::prepare($jwk, $now));
    }

    /**
     * @param \Closure(EncryptionJwk): EncryptionKey $describe
     */
    private function generate(\Closure $describe): EncryptionKey
    {
        $pair = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => self::RSA_BITS]);
        if ($pair === false || ! openssl_pkey_export($pair, $privatePem)) {
            throw new RuntimeException('OpenSSL could not generate a key pair: ' . (string) openssl_error_string());
        }
        $details = openssl_pkey_get_details($pair);
        /** @var array{rsa?: array{n?: string, e?: string}}|false $details */
        $rsa = $details === false ? [] : ($details['rsa'] ?? []);
        if (! isset($rsa['n'], $rsa['e'])) {
            throw new RuntimeException('OpenSSL did not describe the RSA key it generated.');
        }
        $key = $describe(EncryptionJwk::rsa($rsa['n'], $rsa['e']));

        // Sealed before anything is written: if the cipher is unavailable, nothing is.
        $sealed = $this->cipher->encrypt($privatePem, EncryptionKeyRow::context($key->kid()));

        $this->database->execute(
            <<<'SQL'
                INSERT INTO oidc_encryption_keys (
                    kid, public_jwk, private_key_encrypted, status, created_at, activated_at, retired_at, decrypts_until
                ) VALUES (
                    :kid, CAST(:public_jwk AS jsonb), :private_key_encrypted, :status, :created_at, :activated_at,
                    NULL, NULL
                )
                SQL,
            [
                'kid' => $key->kid(),
                'public_jwk' => Jsonb::encode($key->publicJwk->toArray()),
                'private_key_encrypted' => $sealed,
                'status' => $key->status()->value,
                'created_at' => Timestamp::toDatabase($key->createdAt),
                'activated_at' => Timestamp::toDatabaseOrNull($key->activatedAt()),
            ],
        );

        return $key;
    }

    #[\Override]
    public function lockActive(): ?EncryptionKey
    {
        return $this->lockOne("status = 'active'");
    }

    #[\Override]
    public function lockNext(): ?EncryptionKey
    {
        return $this->lockOne("status = 'next'");
    }

    private function lockOne(string $where): ?EncryptionKey
    {
        if (! $this->database->inTransaction()) {
            throw new LogicException('An encryption key can only be locked inside a transaction.');
        }
        $row = $this->database->fetchOne(
            'SELECT ' . EncryptionKeyRow::COLUMNS . ' FROM oidc_encryption_keys WHERE tenant_id = :tenant AND '
            . $where . ' FOR UPDATE',
        );

        return $row === null ? null : EncryptionKeyRow::hydrate($row);
    }

    #[\Override]
    public function save(EncryptionKey $key): void
    {
        $this->database->execute(
            <<<'SQL'
                UPDATE oidc_encryption_keys
                SET status = :status, activated_at = :activated_at, retired_at = :retired_at,
                    decrypts_until = :decrypts_until
                WHERE tenant_id = :tenant AND kid = :kid
                SQL,
            [
                'kid' => $key->kid(),
                'status' => $key->status()->value,
                'activated_at' => Timestamp::toDatabaseOrNull($key->activatedAt()),
                'retired_at' => Timestamp::toDatabaseOrNull($key->retiredAt()),
                'decrypts_until' => Timestamp::toDatabaseOrNull($key->decryptsUntil()),
            ],
        );
    }

    #[\Override]
    public function all(): array
    {
        return array_map(
            EncryptionKeyRow::hydrate(...),
            $this->database->fetchAll(
                'SELECT ' . EncryptionKeyRow::COLUMNS . ' FROM oidc_encryption_keys WHERE tenant_id = :tenant '
                . EncryptionKeyRow::ORDER,
            ),
        );
    }
}
