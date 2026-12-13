<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\Postgres;

use Clavia\Adapter\Secondary\Persistence\PhpDb\Jsonb;
use Clavia\Adapter\Secondary\Persistence\PhpDb\Timestamp;
use Clavia\Domain\Oidc\EncryptionJwk;
use Clavia\Domain\Oidc\EncryptionKey;
use Clavia\Domain\Oidc\EncryptionKeyStatus;

/**
 * The public columns of an `oidc_encryption_keys` row, and the {@see EncryptionKey} they describe. The sealed private
 * key is not among them.
 */
final class EncryptionKeyRow
{
    public const string COLUMNS = 'public_jwk, status, created_at, activated_at, retired_at, decrypts_until';

    /** The order the rotation moves keys in: the next key, the active key, then the retired ones, newest first. */
    public const string ORDER = "ORDER BY status = 'next' DESC, status = 'active' DESC, created_at DESC, kid";

    /** The JWKS's order: the active key first, then the next one. */
    public const string PUBLISHED_ORDER = "ORDER BY status = 'active' DESC, created_at DESC, kid";

    /** The SecretCipher context a key's private half is sealed under: its own `kid`, apart from every other key's. */
    public static function context(string $kid): string
    {
        return 'encryption-key:' . $kid;
    }

    private function __construct()
    {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function hydrate(array $row): EncryptionKey
    {
        /**
         * @var array{public_jwk: string, status: string, created_at: string, activated_at: string|null,
         *            retired_at: string|null, decrypts_until: string|null} $row
         */
        return EncryptionKey::reconstitute(
            EncryptionJwk::fromArray(Jsonb::decodeObject($row['public_jwk'])),
            EncryptionKeyStatus::from($row['status']),
            Timestamp::fromDatabase($row['created_at']),
            Timestamp::fromDatabaseOrNull($row['activated_at']),
            Timestamp::fromDatabaseOrNull($row['retired_at']),
            Timestamp::fromDatabaseOrNull($row['decrypts_until']),
        );
    }
}
