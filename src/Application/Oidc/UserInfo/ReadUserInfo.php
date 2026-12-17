<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Oidc\UserInfo;

use Clavia\Application\OAuth2\ProtectedResource\CheckSenderConstraint;
use Clavia\Application\OAuth2\ProtectedResource\PresentedCredentials;
use Clavia\Application\Oidc\ApplicationClaims;
use Clavia\Application\Oidc\Discovery\ProviderMetadata;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\Claims\ClaimDestination;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\OAuth2\BearerTokenError;
use Clavia\Domain\Oidc\IdentityClaims;
use Clavia\Domain\Oidc\OidcScope;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\ScopeSet;

/**
 * The userinfo endpoint (OIDC Core §5.3): the claims about the person an access token
 * was issued for, as far as its scope releases them.
 *
 * The token is looked up on every call, so revocation takes effect immediately, and
 * the account is re-checked, so a deactivated person stops being described, and so is their membership of the
 * organisation a token is for. A token
 * that names nobody — a machine acting as itself — has nobody to describe. A token bound to a
 * DPoP key is accepted only with a proof from it ({@see CheckSenderConstraint}).
 */
final readonly class ReadUserInfo
{
    /**
     * @param CurrentHosts $tenant Whose endpoint this is: its URL, as discovery names it, is a DPoP proof's
     *                            `htu`.
     */
    public function __construct(
        private AccessTokenRepository $tokens,
        private UserRepository $users,
        private Clock $clock,
        private CheckSenderConstraint $senderConstraint,
        private CurrentHosts $tenant,
        private ApplicationClaims $claims,
        private OrganizationRepository $organizations,
    ) {
    }

    /**
     * @return array<non-empty-string, mixed>
     *
     * @param non-empty-string $method
     *
     * @throws BearerTokenError `invalid_token` for a token that cannot be used here, `invalid_dpop_proof`
     *                          for a bound one without a good proof, `insufficient_scope` for one not
     *                          granted `openid`.
     */
    public function __invoke(PresentedCredentials $credentials, string $method): array
    {
        $token = $this->tokens->findByDigest(Digest::of($credentials->accessToken));

        // One answer for unknown, revoked and expired: the caller learns nothing about
        // which tokens exist.
        if ($token === null || ! $token->isActiveAt($this->clock->now())) {
            throw BearerTokenError::invalidToken('The access token is invalid, expired or revoked.');
        }

        $url = $this->tenant->hosts()->issuer . ProviderMetadata::USERINFO_ENDPOINT;
        ($this->senderConstraint)($token, $credentials, $method, $url);

        if ($token->userId === null) {
            throw BearerTokenError::invalidToken('The access token was not issued for a person.');
        }

        $user = $this->users->find($token->userId);
        if ($user === null || ! $user->isActive()) {
            throw BearerTokenError::invalidToken('The access token was issued for an account that cannot be used.');
        }

        // Checked after the token is known to be valid: a scope problem is only worth
        // reporting about a token, and an account, that could otherwise be used.
        if (! $token->scope->contains(OidcScope::OPENID)) {
            throw BearerTokenError::insufficientScope(
                ScopeSet::fromString(OidcScope::OPENID),
                "The access token was not granted the 'openid' scope.",
            );
        }

        // What the scope releases, then the application's custom claims for userinfo, which never
        // replace a standard claim: their names are never reserved, and `+` keeps the left side.
        // The organisation the token is for comes with them (docs/design/multi-tenancy-organisations.md §2), while the
        // person is still its member: like the account, it is checked again at every call (§7, rule 3).
        $organization = $token->organizationId === null ? null : $this->organizations->find($token->organizationId);
        if (
            $token->organizationId !== null
            && ($organization === null || ! $this->organizations->isMember($organization->id, $user->id))
        ) {
            throw BearerTokenError::invalidToken('The access token was issued for an organization the account left.');
        }

        return IdentityClaims::of($user, $token->scope)
            + ($organization?->claims() ?? [])
            + $this->claims->for($token->clientId, $user, ClaimDestination::UserInfo);
    }
}
