<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Oidc;

/**
 * Where a signing key is in its life.
 *
 * A key only ever goes one way: next, then active, then retired, and any of them may be revoked
 * (docs/design/signing-key-rotation.md).
 * A key may also be created active, when there is no next key to promote: the first one, or a
 * rotation on a server that has none yet.
 */
enum SigningKeyStatus: string
{
    /**
     * Published, with its certificate, and signs no token: the key a rotation promotes, so relying
     * parties that pin keys can add it first. At most one key is next at a time.
     */
    case Next = 'next';
    /** Signs every new token. At most one key is active at a time. */
    case Active = 'active';

    /** Signs nothing; stays published until every token it signed has expired. */
    case Retired = 'retired';

    /**
     * Withdrawn at once, for a key that may be compromised: out of the JWKS from the moment it is
     * revoked, never published nor promoted again, and every token this server recorded under it
     * refused. A next, active or retired key can end here, a next or active one only within a
     * rotation that puts a fresh key in its place.
     */
    case Revoked = 'revoked';
}
