<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Oidc\Keys;

use Clavia\Application\Port\EncryptionKeyStore;
use Clavia\Domain\Oidc\EncryptionKey;
use Clavia\Domain\Shared\Clock;

/**
 * Every encryption key, as `clavia encryption-keys:list` and `GET /api/v1/encryption-keys` show them: the next key,
 * the active one, the retired ones, each with whether it is published and whether it still decrypts.
 */
final readonly class ListEncryptionKeys
{
    public function __construct(private EncryptionKeyStore $keys, private Clock $clock)
    {
    }

    /** @return list<ListedEncryptionKey> */
    public function __invoke(): array
    {
        $now = $this->clock->now();

        return array_map(
            static fn (EncryptionKey $key): ListedEncryptionKey => new ListedEncryptionKey(
                $key,
                $key->isPublished(),
                $key->decryptsAt($now),
            ),
            $this->keys->all(),
        );
    }
}
