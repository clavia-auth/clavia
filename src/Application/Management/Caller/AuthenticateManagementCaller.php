<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Caller;

use Clavia\Application\OAuth2\ProtectedResource\CheckSenderConstraint;
use Clavia\Application\OAuth2\ProtectedResource\PresentedCredentials;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\Authentication\AuthenticationRequirement;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\OAuth2\BearerTokenError;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\Digest;

/**
 * Resolve the bearer token of a Management API request to its caller — or refuse it.
 *
 * Two of the three checks the API makes, in this order, each load-bearing:
 *
 * 1. **The token is live**: known, unrevoked, unexpired, and when it acts for a person,
 *    that account is still active. Re-checked on every request, so deactivating an
 *    operator takes effect at once.
 * 2. **It was issued for this API.** A scope means nothing without an audience:
 *    `read:users` on another API is a different permission spelled the same way. A
 *    token naming no API at all is refused too, whatever its scope says.
 *
 * A token bound to a DPoP key is accepted only with a proof from it, and never as a bearer token
 * ({@see CheckSenderConstraint}).
 *
 * Then, for a token acting for a person, **the sign-in is strong enough** when the
 * Management API's own MFA policy is `required` (docs/design/mfa-policies.md §5.6): a token
 * from a one-factor sign-in is refused with RFC 9470's `insufficient_user_authentication`,
 * naming the `acr_values` the client asks for next, and the person steps up. A machine token
 * has nobody to step up and is not concerned.
 *
 * The last — the scope the operation requires — is {@see ManagementCaller::require()}.
 * Every failure here is the same `invalid_token`: telling "expired" from "for another
 * API" helps only whoever holds a token that is not theirs.
 */
final readonly class AuthenticateManagementCaller
{
    /**
     * @param CurrentHosts $tenant Whose Management API this is: its identifier is the `aud` a token must carry.
     */
    public function __construct(
        private AccessTokenRepository $tokens,
        private UserRepository $users,
        private Clock $clock,
        private CurrentHosts $tenant,
        private ResourceServerRepository $resourceServers,
        private CheckSenderConstraint $senderConstraint,
    ) {
    }

    /**
     * @param non-empty-string $method
     * @param non-empty-string $url    The resource's URL as this server knows it: a DPoP proof's `htu`.
     *
     * @throws BearerTokenError `invalid_token`, `invalid_dpop_proof`, or `insufficient_user_authentication`.
     */
    public function __invoke(PresentedCredentials $credentials, string $method, string $url): ManagementCaller
    {
        $token = $this->tokens->findByDigest(Digest::of($credentials->accessToken));

        if (
            $token === null
            || ! $token->isActiveAt($this->clock->now())
            || $token->audience === null
            || ! $token->audience->equals($this->tenant->hosts()->managementApi())
        ) {
            throw self::refused();
        }
        // A bound token only with a proof from its key, a bearer one only as bearer (RFC 9449 §7).
        ($this->senderConstraint)($token, $credentials, $method, $url);

        if ($token->userId !== null) {
            $user = $this->users->find($token->userId);
            if ($user === null || ! $user->isActive()) {
                throw self::refused();
            }
            $required = AuthenticationRequirement::none()->withMinimum(
                $this->resourceServers->findByIdentifier($this->tenant->hosts()->managementApi())?->mfaPolicy->level(),
            );
            if (! $required->isMetBy($token->authentication->methods)) {
                throw BearerTokenError::insufficientUserAuthentication(
                    $required,
                    'The Management API requires a stronger sign-in.',
                );
            }
        }

        return new ManagementCaller($token->clientId, $token->userId, $token->scope);
    }

    private static function refused(): BearerTokenError
    {
        return BearerTokenError::invalidToken('The access token is expired, revoked, or not valid for this API.');
    }
}
