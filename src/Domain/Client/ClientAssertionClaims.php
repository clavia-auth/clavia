<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Client;

use DateTimeImmutable;

/**
 * The claims of a client assertion that hold (RFC 7523 §3, OIDC Core §9; docs/design/multi-tenancy-organisations.md
 * §2, its audience widened to the endpoint URLs by the maintainer's decision on #509): what is left to spend is its
 * `jti`, until it expires.
 */
final readonly class ClientAssertionClaims
{
    /** Clocks apart by this much do not refuse an assertion made a moment ago. */
    public const int LEEWAY_SECONDS = 5;

    private const int MAX_JTI_LENGTH = 256;

    /**
     * What a request object carries and an assertion never does: `client_id` above all, which RFC 9101 §4 requires
     * of every request object, so a request object a browser saw is never taken for this client's credential.
     */
    private const array REQUEST_PARAMETERS = ['client_id', 'response_type', 'redirect_uri'];

    private function __construct(public string $jti, public DateTimeImmutable $expiresAt)
    {
    }

    /**
     * - no authorization request parameter (`client_id`, `response_type`, `redirect_uri`): it is not a request
     *   object (RFC 9101), which the same key signs and a browser may have seen;
     * - `iss` and `sub` are the client's id (RFC 7523 §3 rules 1 and 2);
     * - `aud` is one string, one of `$audiences`: the issuer, or the URL of the endpoint it is sent to (OIDC Core
     *   §9 recommends the token endpoint's; RFC 9126 §2 makes a PAR endpoint accept its own too). Never a list,
     *   which `draft-ietf-oauth-rfc7523bis` refuses: it let an assertion made for one server count at another;
     * - `exp` is in the future, at most `$maxLifetime` from now and from `iat` (rule 4); `iat` and `nbf`,
     *   when present, are not ahead of the clock;
     * - `jti` is a short string (rule 7), spent afterwards.
     *
     * @param array<string, mixed>   $claims
     * @param non-empty-list<string> $audiences   What `aud` may be, exactly.
     * @param positive-int           $maxLifetime Seconds.
     */
    public static function check(
        array $claims,
        ClientId $client,
        array $audiences,
        DateTimeImmutable $now,
        int $maxLifetime,
    ): self|ClientAssertionRefusal {
        foreach (self::REQUEST_PARAMETERS as $parameter) {
            if (array_key_exists($parameter, $claims)) {
                return ClientAssertionRefusal::AnotherKind;
            }
        }
        if (($claims['iss'] ?? null) !== $client->value || ($claims['sub'] ?? null) !== $client->value) {
            return ClientAssertionRefusal::Subject;
        }
        $audience = $claims['aud'] ?? null;
        if (! is_string($audience) || ! in_array($audience, $audiences, true)) {
            return ClientAssertionRefusal::Audience;
        }

        $at = $now->getTimestamp();
        $exp = $claims['exp'] ?? null;
        if (! is_int($exp)) {
            return ClientAssertionRefusal::Malformed;
        }
        if ($exp <= $at - self::LEEWAY_SECONDS) {
            return ClientAssertionRefusal::Expired;
        }
        if ($exp - $at > $maxLifetime) {
            return ClientAssertionRefusal::Lifetime;
        }
        foreach (['iat', 'nbf'] as $name) {
            $value = $claims[$name] ?? null;
            if ($value === null) {
                continue;
            }
            if (! is_int($value)) {
                return ClientAssertionRefusal::Malformed;
            }
            if ($value > $at + self::LEEWAY_SECONDS) {
                return ClientAssertionRefusal::NotYetValid;
            }
        }
        /** @var mixed $iat */
        $iat = $claims['iat'] ?? null;
        if (is_int($iat) && $exp - $iat > $maxLifetime) {
            return ClientAssertionRefusal::Lifetime;
        }

        $jti = $claims['jti'] ?? null;
        if (! is_string($jti) || $jti === '' || strlen($jti) > self::MAX_JTI_LENGTH) {
            return ClientAssertionRefusal::Jti;
        }

        return new self($jti, $now->setTimestamp($exp));
    }
}
