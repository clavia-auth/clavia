<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\ClientRegistration;

/**
 * Who may register a client at the registration endpoint (RFC 7591), as an operator reads it: the
 * deployment's `CLAVIA_CLIENT_REGISTRATION`, handed over by the composition root, which alone reads settings.
 * Its cases are the setting's values, one for one.
 */
enum RegistrationMode: string
{
    /** Nobody: there is no registration endpoint. */
    case Off = 'off';

    /** A bearer of an initial access token an operator issued. */
    case Token = 'token';

    /** Anybody: a client registering with no token is unvetted (docs/design/open-client-registration.md). */
    case Open = 'open';
}
