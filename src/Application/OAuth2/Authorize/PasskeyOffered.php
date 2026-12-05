<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\Authorize;

/**
 * The person signed in without a passkey, and their connection offers one: send the browser to
 * the offer, holding the request behind a login state it comes back to, whatever they decide
 * (docs/design/passkey-policies.md §5.4).
 */
final readonly class PasskeyOffered implements AuthorizationOutcome
{
    /**
     * @param non-empty-string $loginState The handle under which the request is held.
     */
    public function __construct(public string $loginState)
    {
    }
}
