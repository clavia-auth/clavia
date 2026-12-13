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
 * `require_signed_request_object` asked of a client while this server does not read request objects yet
 * (docs/design/signed-authorization-requests.md §9, slice 1): the keys are kept, but a client required to
 * sign could not sign in. The Management API answers `422` at `/require_signed_request_object`. Lifted
 * when request objects are read (#382).
 */
final class SignedRequestObjectsRefused extends DomainException
{
    public static function notSupportedYet(): self
    {
        return new self(
            'This server does not read signed request objects yet, so no client can be required to send them.',
        );
    }
}
