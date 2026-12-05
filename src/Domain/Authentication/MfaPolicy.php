<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Authentication;

use Clavia\Domain\Shared\InvalidValue;

/**
 * How strong a sign-in an application, or an API, takes people in on
 * (docs/design/mfa-policies.md §2, docs/design/passkey-policies.md §2). The stronger of the two
 * is what a request must meet.
 *
 * - **optional** (the default): what the request asks with `acr_values`, and nothing more.
 *   A person's own second factor is asked whatever the policy.
 * - **required**: the MFA level ({@see AuthenticationLevel::Mfa}).
 * - **phishing_resistant**: the `phr` level ({@see AuthenticationLevel::PhishingResistant}),
 *   which only a passkey reaches. Named for the level, not for the passkey: it is what the
 *   tokens' `acr` and RFC 9470's challenge say, and it stays true if another such method exists.
 *
 * One field, one floor: `phr` already meets MFA, so a second policy beside this one would only
 * add combinations that mean nothing. A request may still ask for more with `acr_values`.
 *
 * A policy applies to new authorizations: tokens issued before it keep working, and report
 * the `acr` they were issued with.
 */
enum MfaPolicy: string
{
    case Optional = 'optional';
    case Required = 'required';
    case PhishingResistant = 'phishing_resistant';

    /**
     * @throws InvalidValue When the value names no policy.
     */
    public static function fromString(string $value): self
    {
        return self::tryFrom($value) ?? throw new InvalidValue(
            "An MFA policy is 'optional', 'required' or 'phishing_resistant'.",
        );
    }

    /** The level this policy demands; null for none. */
    public function level(): ?AuthenticationLevel
    {
        return match ($this) {
            self::Optional => null,
            self::Required => AuthenticationLevel::Mfa,
            self::PhishingResistant => AuthenticationLevel::PhishingResistant,
        };
    }
}
