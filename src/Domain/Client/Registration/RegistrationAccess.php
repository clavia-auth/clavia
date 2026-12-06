<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Client\Registration;

/**
 * How a client that registered itself came in (docs/design/open-client-registration.md §2, §4): with
 * an initial access token an operator issued, or with none at all. A fact of the registration, never
 * of the client's id, so it never needs a new kind of ownership: both are third-party.
 */
enum RegistrationAccess: string
{
    /** An operator's initial access token let it in. */
    case Protected = 'protected';
    /** Nobody let it in: `CLAVIA_CLIENT_REGISTRATION=open`. */
    case Open = 'open';

    /** Whether somebody vouched for it: an unvetted client reaches only the APIs that accept it. */
    public function isVetted(): bool
    {
        return $this === self::Protected;
    }
}
