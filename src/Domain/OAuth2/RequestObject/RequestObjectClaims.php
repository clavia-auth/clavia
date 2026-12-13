<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\OAuth2\RequestObject;

use Clavia\Domain\Client\ClientId;
use DateTimeImmutable;

/**
 * What a request object says once its signature verified (RFC 9101 §4; docs/design/signed-authorization-requests.md
 * §4): every rule about it that is not cryptography, in one place, as `ProofRequirement` is for DPoP.
 *
 * The object is the authorization request: its claims are the parameters, and only they count
 * (RFC 9101 §6.3). Its own JWT claims say who made it and when it is good for:
 *
 * - `iss` is the client, and `client_id` the one the request is sent under (RFC 9126 §3, RFC 9101 §5);
 * - `aud` is this server's issuer, or an array holding it (FAPI 2.0 Message Signing §5.3.1);
 * - `nbf` and `exp` are both present, `exp` at most an hour after `nbf`, `nbf` at most an hour in the
 *   past and {@see SKEW_SECONDS} ahead, and `exp` still ahead (the same section, for every client: an
 *   object with no expiry would be good forever to whoever copied it).
 *
 * It never nests another request (`request`, `request_uri`; RFC 9101 §4), and every parameter is a
 * string, but `max_age`, which may be an integer: every parameter this server reads is a string, and
 * `claims` is not supported.
 */
final readonly class RequestObjectClaims
{
    /** The longest an object may be valid, `exp` after `nbf`, and the oldest its `nbf` may be. */
    public const int MAX_LIFETIME_SECONDS = 3600;

    /** How far ahead of this server's clock an object's `nbf` may be. */
    public const int SKEW_SECONDS = 30;

    /** The JWT's own claims (RFC 7519 §4.1): who made the object and when, never parameters. */
    private const array JWT_CLAIMS = ['iss', 'aud', 'exp', 'nbf', 'iat', 'jti', 'sub'];

    /**
     * @param array<string, mixed> $claims The verified payload, a JSON object.
     */
    public function __construct(private array $claims)
    {
    }

    /** Why the object cannot stand for a request from `$clientId` to `$issuer` at `$now`; null when it can. */
    public function check(ClientId $clientId, string $issuer, DateTimeImmutable $now): ?RequestObjectRefusal
    {
        if (($this->claims['iss'] ?? null) !== $clientId->value) {
            return RequestObjectRefusal::Issuer;
        }
        if (($this->claims['client_id'] ?? null) !== $clientId->value) {
            return RequestObjectRefusal::ClientId;
        }
        if (! $this->isFor($issuer)) {
            return RequestObjectRefusal::Audience;
        }
        if (! $this->isCurrent($now->getTimestamp())) {
            return RequestObjectRefusal::Lifetime;
        }
        if (array_key_exists('request', $this->claims) || array_key_exists('request_uri', $this->claims)) {
            return RequestObjectRefusal::NestedRequest;
        }
        /** @var mixed $value */
        foreach ($this->parameterClaims() as $name => $value) {
            if (! is_string($value) && ! ($name === 'max_age' && is_int($value) && $value >= 0)) {
                return RequestObjectRefusal::Parameter;
            }
        }

        return null;
    }

    /**
     * The authorization request the object carries, as name and value pairs, `client_id` included. Only
     * meaningful for an object {@see check()} accepted.
     *
     * @return list<array{string, string}>
     */
    public function parameters(): array
    {
        $pairs = [];
        /** @var mixed $value */
        foreach ($this->parameterClaims() as $name => $value) {
            if (is_string($value)) {
                $pairs[] = [$name, $value];
            } elseif (is_int($value)) {
                $pairs[] = [$name, (string) $value];
            }
        }

        return $pairs;
    }

    /**
     * @return array<string, mixed>
     */
    private function parameterClaims(): array
    {
        return array_diff_key($this->claims, array_flip(self::JWT_CLAIMS));
    }

    private function isFor(string $issuer): bool
    {
        /** @var mixed $audience */
        $audience = $this->claims['aud'] ?? null;

        return $audience === $issuer || (is_array($audience) && in_array($issuer, $audience, true));
    }

    private function isCurrent(int $now): bool
    {
        /** @var mixed $notBefore */
        $notBefore = $this->claims['nbf'] ?? null;
        /** @var mixed $expiry */
        $expiry = $this->claims['exp'] ?? null;
        if (! is_int($notBefore) || ! is_int($expiry)) {
            return false;
        }

        return $expiry > $now
            && $expiry > $notBefore
            && $expiry - $notBefore <= self::MAX_LIFETIME_SECONDS
            && $notBefore <= $now + self::SKEW_SECONDS
            && $notBefore >= $now - self::MAX_LIFETIME_SECONDS;
    }
}
