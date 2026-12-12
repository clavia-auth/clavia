<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Persistence\PhpDb;

use Clavia\Domain\Authentication\AuthenticationContext;
use Clavia\Domain\Authentication\AuthenticationMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\OAuth2\AccessToken;
use Clavia\Domain\OAuth2\AccessTokenId;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\OAuth2\AuthorizationCodeId;
use Clavia\Domain\OAuth2\Dpop\JwkThumbprint;
use Clavia\Domain\OAuth2\RefreshTokenId;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\ScopeSet;
use DateTimeImmutable;

/**
 * Access tokens in the `oauth2_access_tokens` table.
 */
final readonly class PhpDbAccessTokenRepository implements AccessTokenRepository
{
    public function __construct(private Database $database)
    {
    }

    #[\Override]
    public function add(AccessToken $token): void
    {
        $this->database->execute(
            <<<'SQL'
                INSERT INTO oauth2_access_tokens (
                    id, token_hash, client_id, user_id, authorization_code_id, audience, token_type, scope,
                    issued_at, expires_at, revoked_at, refresh_family_id, auth_time, amr, dpop_jkt, signing_kid
                ) VALUES (
                    :id, :token_hash, :client_id, :user_id, :authorization_code_id, :audience, :token_type, :scope,
                    :issued_at, :expires_at, :revoked_at, :refresh_family_id, :auth_time, CAST(:amr AS jsonb),
                    :dpop_jkt, :signing_kid
                )
                SQL,
            [
                'id' => $token->id->value,
                'token_hash' => $token->digest->toString(),
                'client_id' => $token->clientId->value,
                'user_id' => $token->userId?->value,
                'authorization_code_id' => $token->authorizationCodeId?->value,
                'audience' => $token->audience?->value,
                'token_type' => AccessToken::TOKEN_TYPE,
                'scope' => $token->scope->toString(),
                'issued_at' => Timestamp::toDatabase($token->issuedAt),
                'expires_at' => Timestamp::toDatabase($token->expiresAt),
                'revoked_at' => Timestamp::toDatabaseOrNull($token->revokedAt()),
                'refresh_family_id' => $token->refreshFamilyId?->value,
                'auth_time' => Timestamp::toDatabaseOrNull($token->authentication->authenticatedAt),
                'amr' => Jsonb::encode($token->authentication->methodValues()),
                'dpop_jkt' => $token->dpopJkt?->value,
                'signing_kid' => $token->signingKid,
            ],
        );
    }

    #[\Override]
    public function findByDigest(Digest $digest): ?AccessToken
    {
        /**
         * @var array{id: string, token_hash: string, client_id: string, user_id: string|null,
         *            authorization_code_id: string|null, audience: string|null, scope: string, issued_at: string,
         *            expires_at: string, revoked_at: string|null, refresh_family_id: string|null,
         *            auth_time: string|null, amr: string, dpop_jkt: string|null, signing_kid: string|null}|null $row
         */
        $row = $this->database->fetchOne(
            <<<'SQL'
                SELECT id, token_hash, client_id, user_id, authorization_code_id, audience, scope,
                       issued_at, expires_at, revoked_at, refresh_family_id, auth_time, amr, dpop_jkt, signing_kid
                FROM oauth2_access_tokens
                WHERE token_hash = :token_hash
                SQL,
            ['token_hash' => $digest->toString()],
        );

        if ($row === null) {
            return null;
        }

        return AccessToken::reconstitute(
            AccessTokenId::fromString($row['id']),
            Digest::fromHex($row['token_hash']),
            ClientId::fromString($row['client_id']),
            $row['user_id'] === null ? null : UserId::fromString($row['user_id']),
            $row['authorization_code_id'] === null
                ? null
                : AuthorizationCodeId::fromString($row['authorization_code_id']),
            $row['audience'] === null ? null : Audience::fromString($row['audience']),
            ScopeSet::fromString($row['scope']),
            Timestamp::fromDatabase($row['issued_at']),
            Timestamp::fromDatabase($row['expires_at']),
            Timestamp::fromDatabaseOrNull($row['revoked_at']),
            $row['refresh_family_id'] === null ? null : RefreshTokenId::fromString($row['refresh_family_id']),
            AuthenticationContext::reconstitute(
                Timestamp::fromDatabaseOrNull($row['auth_time']),
                array_map(AuthenticationMethod::from(...), Jsonb::decodeStrings($row['amr'])),
            ),
            $row['dpop_jkt'] === null ? null : JwkThumbprint::fromString($row['dpop_jkt']),
            $row['signing_kid'],
        );
    }

    #[\Override]
    public function revoke(AccessTokenId $id, DateTimeImmutable $now): int
    {
        return $this->database->execute(
            'UPDATE oauth2_access_tokens SET revoked_at = :now WHERE id = :id AND revoked_at IS NULL',
            ['now' => Timestamp::toDatabase($now), 'id' => $id->value],
        );
    }

    #[\Override]
    public function revokeFamily(RefreshTokenId $family, DateTimeImmutable $now): int
    {
        return $this->database->execute(
            <<<'SQL'
                UPDATE oauth2_access_tokens
                SET revoked_at = :now
                WHERE refresh_family_id = :family_id AND revoked_at IS NULL
                SQL,
            ['now' => Timestamp::toDatabase($now), 'family_id' => $family->value],
        );
    }

    #[\Override]
    public function revokeIssuedFrom(AuthorizationCodeId $code, DateTimeImmutable $now): int
    {
        return $this->database->execute(
            <<<'SQL'
                UPDATE oauth2_access_tokens
                SET revoked_at = :now
                WHERE authorization_code_id = :code_id AND revoked_at IS NULL
                SQL,
            ['now' => Timestamp::toDatabase($now), 'code_id' => $code->value],
        );
    }

    #[\Override]
    public function revokeSignedBy(
        string $kid,
        DateTimeImmutable $activeFrom,
        DateTimeImmutable $activeUntil,
        DateTimeImmutable $now,
    ): int {
        return $this->database->execute(
            <<<'SQL'
                UPDATE oauth2_access_tokens
                SET revoked_at = :now
                WHERE revoked_at IS NULL AND expires_at > :now
                    AND (
                        signing_kid = :kid
                        OR (
                            signing_kid IS NULL AND issued_at >= :active_from AND issued_at <= :active_until
                            AND audience IN (SELECT identifier FROM resource_servers WHERE access_token_format = 'jwt')
                        )
                    )
                SQL,
            [
                'now' => Timestamp::toDatabase($now),
                'kid' => $kid,
                'active_from' => Timestamp::toDatabase($activeFrom),
                'active_until' => Timestamp::toDatabase($activeUntil),
            ],
        );
    }

    #[\Override]
    public function revokeIssuedToClient(ClientId $client, Audience $audience, DateTimeImmutable $now): int
    {
        return $this->database->execute(
            <<<'SQL'
                UPDATE oauth2_access_tokens
                SET revoked_at = :now
                WHERE client_id = :client_id AND user_id IS NULL AND audience = :audience
                    AND revoked_at IS NULL AND expires_at > :now
                SQL,
            ['now' => Timestamp::toDatabase($now), 'client_id' => $client->value, 'audience' => $audience->value],
        );
    }

    #[\Override]
    public function revokeHeldForPeople(ClientId $client, Audience $audience, DateTimeImmutable $now): int
    {
        return $this->database->execute(
            <<<'SQL'
                UPDATE oauth2_access_tokens
                SET revoked_at = :now
                WHERE client_id = :client_id AND user_id IS NOT NULL AND audience = :audience
                    AND revoked_at IS NULL AND expires_at > :now
                SQL,
            ['now' => Timestamp::toDatabase($now), 'client_id' => $client->value, 'audience' => $audience->value],
        );
    }

    #[\Override]
    public function revokeHeldForPeopleExcept(Audience $audience, array $kept, DateTimeImmutable $now): int
    {
        return $this->database->execute(
            <<<'SQL'
                UPDATE oauth2_access_tokens
                SET revoked_at = :now
                WHERE user_id IS NOT NULL AND audience = :audience
                    AND client_id NOT IN (SELECT jsonb_array_elements_text(CAST(:kept AS jsonb)))
                    AND revoked_at IS NULL AND expires_at > :now
                SQL,
            [
                'now' => Timestamp::toDatabase($now),
                'audience' => $audience->value,
                'kept' => Jsonb::encode(array_map(static fn (ClientId $client): string => $client->value, $kept)),
            ],
        );
    }

    #[\Override]
    public function revokeHeldForPeopleCarrying(
        ClientId $client,
        Audience $audience,
        ScopeSet $scopes,
        DateTimeImmutable $now,
    ): int {
        if ($scopes->isEmpty()) {
            return 0;
        }

        return $this->database->execute(
            <<<'SQL'
                UPDATE oauth2_access_tokens
                SET revoked_at = :now
                WHERE client_id = :client_id AND user_id IS NOT NULL AND audience = :audience
                    AND string_to_array(scope, ' ') && ARRAY(SELECT jsonb_array_elements_text(CAST(:scopes AS jsonb)))
                    AND revoked_at IS NULL AND expires_at > :now
                SQL,
            [
                'now' => Timestamp::toDatabase($now),
                'client_id' => $client->value,
                'audience' => $audience->value,
                'scopes' => Jsonb::encode($scopes->toList()),
            ],
        );
    }
}
