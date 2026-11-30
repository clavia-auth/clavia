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
 * The scope values OpenID Connect defines (OIDC Core §3.1.2.1, §5.4).
 */
final class OidcScope
{
    /** Makes an authorization request an OpenID Connect authentication request. */
    public const string OPENID = 'openid';

    public const string PROFILE = 'profile';

    public const string EMAIL = 'email';

    /**
     * Asks for access that outlasts the person's presence (OIDC Core §11). This server grants a refresh token
     * to a client registered for the `refresh_token` grant whether or not the scope is asked, which §11 allows
     * ("Refresh Tokens MAY be granted in other contexts"), so the scope is accepted, shown to a person who is
     * asked for consent, and recorded on the grant and its tokens; it changes no other decision. It has no
     * meaning in a flow that issues no authorization code, and there is none here.
     */
    public const string OFFLINE_ACCESS = 'offline_access';

    private function __construct()
    {
    }
}
