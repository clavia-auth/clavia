<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Oidc\Keys;

use Clavia\Application\Port\EncryptionKeys;
use Clavia\Domain\Oidc\EncryptionJwk;

/**
 * The keys clients encrypt request objects to, for the JWK Set beside the signing keys (RFC 7517 §4.2, `use: enc`;
 * docs/design/encrypted-request-objects.md §6): the active key, then the next one.
 */
final readonly class PublishEncryptionKeys
{
    public function __construct(private EncryptionKeys $keys)
    {
    }

    /** @return list<EncryptionJwk> */
    public function __invoke(): array
    {
        return $this->keys->publicKeys();
    }
}
