<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\OAuth2;

/**
 * The address an application suggests the person will sign in with: `login_hint` (OpenID Connect Core
 * §3.1.2.1), so an application that already knows it does not make them type it again.
 *
 * A hint, and nothing more. It identifies nobody, selects no connection, and relieves no password, passkey
 * or factor of anything: all it ever does is fill a field the person can change. Whatever it says, nothing
 * is refused for it — a value this class cannot use is dropped, as a malformed `ui_locales` tag is.
 *
 * Only an address is kept. The specification allows other identifiers (a phone number, an account name),
 * but these pages have one field to fill and it is an address field, so a hint that is not one has nowhere
 * to go. It is bounded at 254 characters, the longest address SMTP carries (RFC 5321 §4.5.3.1.3).
 *
 * A browser already signed in as somebody else than the hint names is not taken as the hinted person: the
 * request is for them, so they are asked to sign in, with the field filled ({@see self::names()}).
 */
final readonly class LoginHint
{
    private const int MAX_LENGTH = 254;

    private function __construct(public string $value)
    {
    }

    /**
     * A `login_hint` as a request carries it, or as it was read back from where the request is held:
     * null when there is none, and null when it is not an address this server could fill a field with.
     */
    public static function fromString(?string $value): ?self
    {
        $hint = trim($value ?? '');
        if ($hint === '' || strlen($hint) > self::MAX_LENGTH) {
            return null;
        }

        return filter_var($hint, FILTER_VALIDATE_EMAIL, FILTER_FLAG_EMAIL_UNICODE) === false
            ? null
            : new self($hint);
    }

    /**
     * Whether this is the address of the person who holds `$address`, as an address is matched everywhere
     * else here: whatever the case either is written in. The authorization endpoint asks it of a session's
     * person, so a hint naming somebody else asks for that somebody rather than going on as the session.
     */
    public function names(string $address): bool
    {
        return mb_strtolower($this->value) === mb_strtolower(trim($address));
    }

    public function toString(): string
    {
        return $this->value;
    }
}
