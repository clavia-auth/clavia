<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Clients;

use DomainException;

/**
 * A `jwks_uri` this server will not fetch: not https, a fragment, an address the outbound URL policy refuses,
 * or one given beside `jwks` (RFC 7591 §2: never both). The Management API answers `422` at `/jwks_uri`.
 */
final class KeySetUrlRefused extends DomainException
{
    public static function besideHeldKeys(): self
    {
        return new self('A client registers its keys (jwks) or where it publishes them (jwks_uri), never both.');
    }
}
