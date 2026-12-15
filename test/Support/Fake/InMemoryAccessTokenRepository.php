<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\OAuth2\AccessToken;
use Clavia\Domain\OAuth2\AccessTokenId;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\OAuth2\AuthorizationCodeId;
use Clavia\Domain\OAuth2\RefreshTokenId;
use Clavia\Domain\OAuth2\SignedAccessTokens;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\ScopeSet;
use DateTimeImmutable;

/**
 * Access tokens kept in an array.
 */
final class InMemoryAccessTokenRepository implements AccessTokenRepository
{
    use TenantPartitioned;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['tokens', 'jwtAudiences'];

    /** @var array<string, AccessToken> Keyed by digest. */
    private array $tokens = [];

    /** @var list<string> The identifiers of the APIs that take JWTs. */
    private array $jwtAudiences = [];

    #[\Override]
    public function add(AccessToken $token): void
    {
        $this->partition();
        $this->tokens[$token->digest->toString()] = $token;
    }

    #[\Override]
    public function findByDigest(Digest $digest): ?AccessToken
    {
        $this->partition();
        return $this->tokens[$digest->toString()] ?? null;
    }

    #[\Override]
    public function revoke(AccessTokenId $id, DateTimeImmutable $now): int
    {
        $this->partition();
        return $this->revokeWhere(static fn (AccessToken $token): bool => $token->id->equals($id), $now);
    }

    #[\Override]
    public function revokeIssuedFrom(AuthorizationCodeId $code, DateTimeImmutable $now): int
    {
        $this->partition();
        return $this->revokeWhere(
            static fn (AccessToken $token): bool => $token->authorizationCodeId?->equals($code) === true,
            $now,
        );
    }

    #[\Override]
    public function revokeSignedBy(
        string $kid,
        DateTimeImmutable $activeFrom,
        DateTimeImmutable $activeUntil,
        DateTimeImmutable $now,
    ): int {
        $this->partition();
        return $this->revokeWhere(
            fn (AccessToken $token): bool => $this->recordedWith($kid, $token, $now)
                || $this->issuedWhileActive($activeFrom, $activeUntil, $token, $now),
            $now,
        );
    }

    #[\Override]
    public function countSignedBy(
        string $kid,
        DateTimeImmutable $activeFrom,
        DateTimeImmutable $activeUntil,
        DateTimeImmutable $now,
    ): SignedAccessTokens {
        $this->partition();
        $exact = 0;
        $estimated = 0;
        foreach ($this->tokens as $token) {
            if ($this->recordedWith($kid, $token, $now)) {
                $exact++;
            } elseif ($this->issuedWhileActive($activeFrom, $activeUntil, $token, $now)) {
                $estimated++;
            }
        }

        return new SignedAccessTokens($exact, $estimated);
    }

    /**
     * Tokens for this API are JWTs, as an API's `access_token_format` says in storage: what a revocation reads to find
     * the JWTs recorded before their `kid` was kept.
     */
    public function apiTakesJwts(Audience $audience): void
    {
        $this->partition();
        $this->jwtAudiences[] = $audience->value;
    }

    /** A live token recorded with the key's `kid`. */
    private function recordedWith(string $kid, AccessToken $token, DateTimeImmutable $now): bool
    {
        return $token->signingKid === $kid && self::isLive($token, $now);
    }

    /** A live token recorded with no `kid`, issued while the key was active, for an API that takes JWTs. */
    private function issuedWhileActive(
        DateTimeImmutable $activeFrom,
        DateTimeImmutable $activeUntil,
        AccessToken $token,
        DateTimeImmutable $now,
    ): bool {
        return $token->signingKid === null
            && self::isLive($token, $now)
            && $token->issuedAt >= $activeFrom
            && $token->issuedAt <= $activeUntil
            && $token->audience !== null
            && in_array($token->audience->value, $this->jwtAudiences, true);
    }

    private static function isLive(AccessToken $token, DateTimeImmutable $now): bool
    {
        return ! $token->isRevoked() && ! $token->isExpiredAt($now);
    }

    #[\Override]
    public function revokeIssuedToClient(ClientId $client, Audience $audience, DateTimeImmutable $now): int
    {
        $this->partition();
        return $this->revokeWhere(
            static fn (AccessToken $token): bool => $token->userId === null
                && $token->clientId->equals($client)
                && $token->audience?->equals($audience) === true
                && ! $token->isExpiredAt($now),
            $now,
        );
    }

    #[\Override]
    public function revokeHeldForPeople(ClientId $client, Audience $audience, DateTimeImmutable $now): int
    {
        $this->partition();
        return $this->revokeWhere(
            static fn (AccessToken $token): bool => $token->userId !== null
                && $token->clientId->equals($client)
                && $token->audience?->equals($audience) === true
                && ! $token->isExpiredAt($now),
            $now,
        );
    }

    #[\Override]
    public function revokeHeldForPeopleExcept(Audience $audience, array $kept, DateTimeImmutable $now): int
    {
        $this->partition();
        return $this->revokeWhere(
            static fn (AccessToken $token): bool => $token->userId !== null
                && $token->audience?->equals($audience) === true
                && ! array_any($kept, static fn (ClientId $client): bool => $client->equals($token->clientId))
                && ! $token->isExpiredAt($now),
            $now,
        );
    }

    #[\Override]
    public function revokeHeldForPeopleCarrying(
        ClientId $client,
        Audience $audience,
        ScopeSet $scopes,
        DateTimeImmutable $now,
    ): int {
        $this->partition();
        return $this->revokeWhere(
            static fn (AccessToken $token): bool => $token->userId !== null
                && $token->clientId->equals($client)
                && $token->audience?->equals($audience) === true
                && ! $token->scope->intersect($scopes)->isEmpty()
                && ! $token->isExpiredAt($now),
            $now,
        );
    }

    #[\Override]
    public function revokeFamily(RefreshTokenId $family, DateTimeImmutable $now): int
    {
        $this->partition();
        return $this->revokeWhere(
            static fn (AccessToken $token): bool => $token->refreshFamilyId?->equals($family) === true,
            $now,
        );
    }

    /**
     * @return list<AccessToken> Everything stored, for assertions.
     */
    public function all(): array
    {
        $this->partition();
        return array_values($this->tokens);
    }

    /**
     * @param callable(AccessToken): bool $matches
     */
    private function revokeWhere(callable $matches, DateTimeImmutable $now): int
    {
        $revoked = 0;
        foreach ($this->tokens as $key => $token) {
            if ($matches($token) && ! $token->isRevoked()) {
                $this->tokens[$key] = $token->revoked($now);
                $revoked++;
            }
        }

        return $revoked;
    }
}
