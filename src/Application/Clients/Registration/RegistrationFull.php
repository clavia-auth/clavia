<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Clients\Registration;

use RuntimeException;

/**
 * Open registration is full (docs/design/open-client-registration.md §5.1): as many unvetted clients
 * never used exist as `CLAVIA_CLIENT_REGISTRATION_OPEN_MAX_UNUSED` allows. `503` with `Retry-After`; a
 * registration with an initial access token, and every sign-in, are not concerned.
 */
final class RegistrationFull extends RuntimeException
{
    public const int RETRY_AFTER_SECONDS = 3600;

    public function __construct()
    {
        parent::__construct('Open client registration is full.');
    }
}
