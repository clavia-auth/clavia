<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Oidc\Keys;

use Clavia\Application\Port\SigningKeyCertificates;
use Clavia\Application\Port\SigningKeyStore;
use Clavia\Domain\Oidc\SigningKey;
use Clavia\Domain\Shared\Clock;

/**
 * Every signing key, newest first, with its place in the rotation and its certificate: `clavia keys:list`, and
 * `GET /api/v1/signing-keys`. Asking for the active key's certificate builds it if it has none yet.
 *
 * The active key also says when it would leave the JWKS were the keys rotated now: before rotating, an operator
 * knows how long relying parties will still find it.
 */
final readonly class ListSigningKeys
{
    /**
     * @param positive-int $graceSeconds How long a rotation keeps the key it retires published:
     *                                   {@see RotateSigningKey::grace()}, the rotation's own.
     */
    public function __construct(
        private SigningKeyStore $keys,
        private Clock $clock,
        private SigningKeyCertificates $certificates,
        private int $graceSeconds,
    ) {
    }

    /** @return list<ListedSigningKey> */
    public function __invoke(): array
    {
        $now = $this->clock->now();

        return array_map(
            fn (SigningKey $key): ListedSigningKey => new ListedSigningKey(
                $key,
                $key->isPublishedAt($now),
                $this->certificates->of($key->publicJwk),
                $key->publishedUntilIfRetiredAt($now, $this->graceSeconds),
            ),
            $this->keys->all(),
        );
    }
}
