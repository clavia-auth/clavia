<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Authentication\Mfa\AskForStrongerSignIn;
use Clavia\Application\Authentication\Passkey\OfferPasskey;
use Clavia\Application\Authentication\Sessions;
use Clavia\Application\Connection\ConnectionAccess;
use Clavia\Application\OAuth2\Authorize\AuthorizationRequestRules;
use Clavia\Application\OAuth2\Authorize\Authorize;
use Clavia\Application\OAuth2\RequestObject\ReadRequestObject;
use Clavia\Application\Port\ConsentStateStore;
use Clavia\Application\Port\LoginStateStore;
use Clavia\Application\Port\NonceRegistry;
use Clavia\Application\Port\PushedAuthorizationRequestStore;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Configuration\Settings;
use Clavia\Domain\Consent\ConsentRepository;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\OAuth2\AuthorizationCodeRepository;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Rbac\RoleRepository;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\RandomSource;
use Clavia\Domain\Shared\SecretGenerator;
use Psr\Container\ContainerInterface;

final class AuthorizeFactory
{
    public function __invoke(ContainerInterface $container): Authorize
    {
        /** @var AuthorizationRequestRules $rules */
        $rules = $container->get(AuthorizationRequestRules::class);
        /** @var PushedAuthorizationRequestStore $pushedRequests */
        $pushedRequests = $container->get(PushedAuthorizationRequestStore::class);
        /** @var AuthorizationCodeRepository $codes */
        $codes = $container->get(AuthorizationCodeRepository::class);
        /** @var LoginStateStore $loginStates */
        $loginStates = $container->get(LoginStateStore::class);
        /** @var NonceRegistry $nonces */
        $nonces = $container->get(NonceRegistry::class);
        /** @var RoleRepository $roles */
        $roles = $container->get(RoleRepository::class);
        /** @var UserRepository $users */
        $users = $container->get(UserRepository::class);
        /** @var ConsentRepository $consents */
        $consents = $container->get(ConsentRepository::class);
        /** @var ConsentStateStore $consentStates */
        $consentStates = $container->get(ConsentStateStore::class);
        /** @var ConnectionAccess $connections */
        $connections = $container->get(ConnectionAccess::class);
        /** @var SecretGenerator $secrets */
        $secrets = $container->get(SecretGenerator::class);
        /** @var RandomSource $random */
        $random = $container->get(RandomSource::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);

        $lifetime = $settings->authorizationCodeLifetime;
        assert($lifetime > 0);
        // A used nonce is remembered until neither the code carrying it nor an ID token
        // minted from that code can still be valid.
        $nonceLifetime = $lifetime + $settings->idTokenLifetime;
        assert($nonceLifetime > 0);

        /** @var Sessions $sessions */
        $sessions = $container->get(Sessions::class);

        /** @var AskForStrongerSignIn $strongerSignIn */
        $strongerSignIn = $container->get(AskForStrongerSignIn::class);
        /** @var OfferPasskey $offerPasskey */
        $offerPasskey = $container->get(OfferPasskey::class);
        /** @var ReadRequestObject $requestObjects */
        $requestObjects = $container->get(ReadRequestObject::class);
        $parLifetime = $settings->parLifetime;
        assert($parLifetime > 0);

        /** @var OrganizationRepository $organizations */
        $organizations = $container->get(OrganizationRepository::class);
        /** @var CurrentHosts $tenant */
        $tenant = $container->get(CurrentHosts::class);

        return new Authorize(
            $rules,
            $codes,
            $loginStates,
            $nonces,
            $roles,
            $users,
            $consents,
            $consentStates,
            $connections,
            $sessions,
            $pushedRequests,
            $strongerSignIn,
            $offerPasskey,
            $secrets,
            $random,
            $clock,
            $lifetime,
            $nonceLifetime,
            $requestObjects,
            $parLifetime,
            $organizations,
            $tenant,
        );
    }
}
