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
use Clavia\Domain\OAuth2\SignedAccessTokens;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\ScopeSet;
use Clavia\Domain\Tenancy\CustomDomainName;
use DateTimeImmutable;

/**
 * Access tokens in the `oauth2_access_tokens` table.
 */
final readonly class PhpDbAccessTokenRepository implements AccessTokenRepository
{
    /**
     * The tokens a revocation of a signing key reaches (docs/design/signing-key-rotation.md §5.2): live, and either
     * recorded with its `kid` ({@see self::RECORDED_WITH_KID}) or recorded before the `kid` was kept and issued while
     * it was active, for an API that takes JWTs ({@see self::ISSUED_WHILE_ACTIVE}). Written once, for the revocation
     * and its count alike, so the count is never another rule than the one it foretells.
     */
    private const string SIGNED_BY = 'tenant_id = :tenant AND revoked_at IS NULL AND expires_at > :now AND ('
        . self::RECORDED_WITH_KID . ' OR (' . self::ISSUED_WHILE_ACTIVE . '))';

    private const string RECORDED_WITH_KID = 'signing_kid = :kid';

    private const string ISSUED_WHILE_ACTIVE = 'signing_kid IS NULL'
        . ' AND issued_at >= :active_from AND issued_at <= :active_until'
        . ' AND audience IN (SELECT identifier FROM resource_servers'
        . " WHERE tenant_id = :tenant AND access_token_format = 'jwt')";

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
                    issued_at, expires_at, revoked_at, refresh_family_id, auth_time, amr, dpop_jkt, signing_kid,
                    organization_id, custom_domain
                ) VALUES (
                    :id, :token_hash, :client_id, :user_id, :authorization_code_id, :audience, :token_type, :scope,
                    :issued_at, :expires_at, :revoked_at, :refresh_family_id, :auth_time, CAST(:amr AS jsonb),
                    :dpop_jkt, :signing_kid, :organization_id, :custom_domain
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
                'organization_id' => $token->organizationId?->value,
                'custom_domain' => $token->customDomain?->value,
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
         *            auth_time: string|null, amr: string, dpop_jkt: string|null, signing_kid: string|null,
         *            organization_id: string|null, custom_domain: string|null}|null $row
         */
        $row = $this->database->fetchOne(
            <<<'SQL'
                SELECT id, token_hash, client_id, user_id, authorization_code_id, audience, scope,
                       issued_at, expires_at, revoked_at, refresh_family_id, auth_time, amr, dpop_jkt, signing_kid,
                       organization_id, custom_domain
                FROM oauth2_access_tokens
                WHERE tenant_id = :tenant AND token_hash = :token_hash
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
            $row['organization_id'] === null ? null : OrganizationId::fromString($row['organization_id']),
            $row['custom_domain'] === null ? null : CustomDomainName::fromString($row['custom_domain']),
        );
    }

    #[\Override]
    public function revoke(AccessTokenId $id, DateTimeImmutable $now): int
    {
        return $this->database->execute(
            'UPDATE oauth2_access_tokens SET revoked_at = :now'
            . ' WHERE tenant_id = :tenant AND id = :id AND revoked_at IS NULL',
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
                WHERE tenant_id = :tenant AND refresh_family_id = :family_id AND revoked_at IS NULL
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
                WHERE tenant_id = :tenant AND authorization_code_id = :code_id AND revoked_at IS NULL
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
            'UPDATE oauth2_access_tokens SET revoked_at = :now WHERE ' . self::SIGNED_BY,
            self::signedByParameters($kid, $activeFrom, $activeUntil, $now),
        );
    }

    #[\Override]
    public function countSignedBy(
        string $kid,
        DateTimeImmutable $activeFrom,
        DateTimeImmutable $activeUntil,
        DateTimeImmutable $now,
    ): SignedAccessTokens {
        // The revocation's rows, each counted in the part that reaches it: a row with the `kid` never has a null one.
        /** @var array{exact: int, estimated: int} $row */
        $row = $this->database->fetchOne(
            'SELECT count(*) FILTER (WHERE ' . self::RECORDED_WITH_KID . ') AS exact,'
            . ' count(*) FILTER (WHERE ' . self::ISSUED_WHILE_ACTIVE . ') AS estimated'
            . ' FROM oauth2_access_tokens WHERE ' . self::SIGNED_BY,
            self::signedByParameters($kid, $activeFrom, $activeUntil, $now),
        );

        return new SignedAccessTokens(max(0, $row['exact']), max(0, $row['estimated']));
    }

    /**
     * @return array<string, string>
     */
    private static function signedByParameters(
        string $kid,
        DateTimeImmutable $activeFrom,
        DateTimeImmutable $activeUntil,
        DateTimeImmutable $now,
    ): array {
        return [
            'now' => Timestamp::toDatabase($now),
            'kid' => $kid,
            'active_from' => Timestamp::toDatabase($activeFrom),
            'active_until' => Timestamp::toDatabase($activeUntil),
        ];
    }

    #[\Override]
    public function revokeIssuedToClient(ClientId $client, Audience $audience, DateTimeImmutable $now): int
    {
        return $this->database->execute(
            <<<'SQL'
                UPDATE oauth2_access_tokens
                SET revoked_at = :now
                WHERE tenant_id = :tenant AND client_id = :client_id AND user_id IS NULL AND audience = :audience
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
                WHERE tenant_id = :tenant AND client_id = :client_id AND user_id IS NOT NULL
                    AND audience = :audience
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
                WHERE tenant_id = :tenant AND user_id IS NOT NULL AND audience = :audience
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
                WHERE tenant_id = :tenant AND client_id = :client_id AND user_id IS NOT NULL
                    AND audience = :audience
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
