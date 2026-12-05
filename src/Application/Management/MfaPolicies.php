<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management;

use Clavia\Domain\Authentication\MfaPolicy;
use Clavia\Domain\Shared\InvalidValue;

/**
 * The MFA policy an operator may give an application or an API: the one place that reads the
 * value, for the four operations that take it (docs/design/passkey-policies.md §2).
 *
 * A policy is kept only if somebody could meet it here. `phishing_resistant` is met by a passkey
 * and by nothing else, so with passkeys off it is refused when written. Should passkeys be turned
 * off afterwards, the authorization endpoint fails closed (`unmet_authentication_requirements`):
 * this check is a courtesy to the operator, never what the policy rests on.
 */
final readonly class MfaPolicies
{
    /**
     * @param bool $passkeysEnabled Whether people can make and use passkeys on this server
     *                              (`CLAVIA_PASSKEYS_ENABLED`, and an https issuer).
     */
    public function __construct(private bool $passkeysEnabled)
    {
    }

    /**
     * @throws InvalidValue      When the value names no policy.
     * @throws PolicyCannotBeMet When nobody could sign in as the policy asks.
     */
    public function named(string $value): MfaPolicy
    {
        $policy = MfaPolicy::fromString($value);
        if ($policy === MfaPolicy::PhishingResistant && ! $this->passkeysEnabled) {
            throw PolicyCannotBeMet::passkeysAreOff();
        }

        return $policy;
    }
}
