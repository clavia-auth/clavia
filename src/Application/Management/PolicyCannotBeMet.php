<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management;

use RuntimeException;

/**
 * An MFA policy this server could let nobody meet: `phishing_resistant` while passkeys are off
 * (docs/design/passkey-policies.md §2). Refused where it is written, since a policy nobody can
 * meet is an outage written as a setting. The Management API answers `422` at `/mfa_policy`.
 */
final class PolicyCannotBeMet extends RuntimeException
{
    public static function passkeysAreOff(): self
    {
        return new self('This policy asks for a passkey, and passkeys are turned off on this server.');
    }
}
