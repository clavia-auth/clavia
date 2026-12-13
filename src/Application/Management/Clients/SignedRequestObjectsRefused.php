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
 * `require_signed_request_object` asked of a client with no keys to verify its request objects with, or
 * the keys of a client that requires it taken away (RFC 9101 §10.5; docs/design/signed-authorization-requests.md
 * §4): it could never sign in. The Management API answers `422` at `/require_signed_request_object`.
 */
final class SignedRequestObjectsRefused extends DomainException
{
    public static function withoutKeys(): self
    {
        return new self('A client that must sign its requests registers the keys that verify them (jwks).');
    }
}
