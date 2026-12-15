<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Connections;

/**
 * How this deployment screens a password chosen in a pool: `GET /api/v1/password-screening`.
 */
final readonly class PasswordScreening
{
    /**
     * @param bool $breachedPasswordCheck Whether a new password found in Have I Been Pwned's Pwned Passwords is
     *                                    refused, at sign-up, at a reset and through the Management API
     *                                    (`CLAVIA_BREACHED_PASSWORD_CHECK`, NIST SP 800-63B §5.1.1.2).
     */
    public function __construct(public bool $breachedPasswordCheck)
    {
    }
}
