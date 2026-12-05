<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Connections;

use DomainException;

/**
 * `offer_passkeys` asked of a connection whose accounts are another provider's
 * (docs/design/passkey-policies.md §2): only a pool or the `email` connection offers passkeys. The
 * Management API answers `422` at `/offer_passkeys`, never naming the connection.
 */
final class OfferPasskeysRefused extends DomainException
{
    public static function forStrategy(): self
    {
        return new self('Only a database connection or the email connection offers passkeys.');
    }
}
