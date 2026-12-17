<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\Token;

use Clavia\Application\Clients\VettedClients;
use Clavia\Application\OAuth2\DelegatedAccess;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\OAuth2\OAuth2Error;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Rbac\RoleRepository;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\ScopeSet;

/**
 * What a token issued on a person's behalf may carry, decided afresh at every issuance —
 * a code redeemed, a refresh — rather than trusted from when it was authorized.
 *
 * Two vocabularies travel in one scope. The OIDC scopes describe the person, who
 * consented to them, and pass untouched. An API's permissions decide what the token can
 * do: only those the API still defines; on an API that admits only granted applications, only
 * those the application's user grant names there now (docs/design/user-grants.md §5.2); and on
 * an API that enforces roles, only those the person's roles grant there now. A grant for an organisation is good only
 * while the person is still its member, and counts the roles given within it
 * (docs/design/multi-tenancy-organisations.md §5.1, steps 4 and 6).
 */
final readonly class UserScope
{
    /**
     * @param ScopeSet $supportedScopes The OIDC scopes, valid whatever API a grant names.
     */
    public function __construct(
        private ResourceServerRepository $resourceServers,
        private RoleRepository $roles,
        private ScopeSet $supportedScopes,
        private VettedClients $vetted,
        private DelegatedAccess $delegated,
        private OrganizationRepository $organizations,
    ) {
    }

    /**
     * `$authorized`, cut to what may be issued now — or why nothing may.
     *
     * @param OrganizationId|null $organization The organisation the grant is for, if any.
     *
     * @return ScopeSet|OAuth2Error An `invalid_grant` when the person left the organisation the grant is for (or it
     *                              is gone), when the API is gone, when it no longer accepts the client, or when it
     *                              enforces roles and the person holds nothing there any more.
     */
    public function now(
        ScopeSet $authorized,
        UserId $user,
        ?Audience $audience,
        ClientId $client,
        ?OrganizationId $organization = null,
    ): ScopeSet|OAuth2Error {
        // A token names an organisation only while the person belongs to it (§7, rule 3): checked at every issuance,
        // a refresh included.
        if ($organization !== null && ! $this->organizations->isMember($organization, $user)) {
            return OAuth2Error::invalidGrant(
                'The account is no longer a member of the organization this grant is for.',
            );
        }
        if ($audience === null) {
            return $authorized->intersect($this->supportedScopes);
        }

        $resourceServer = $this->resourceServers->findByIdentifier($audience);
        if ($resourceServer === null) {
            return OAuth2Error::invalidGrant('The API this grant was issued for is no longer registered.');
        }
        // Refused where it is asked for; here too, so a role given within an organisation never counts on a system API.
        if ($organization !== null && $resourceServer->isSystem) {
            return OAuth2Error::invalidGrant("The tenant's own APIs are never authorized for an organization.");
        }

        // An API that stopped accepting applications nobody vetted stops their tokens at the next one
        // (docs/design/open-client-registration.md §5.2), as roles taken away do.
        if (! $this->vetted->mayReach($client, $resourceServer)) {
            return OAuth2Error::invalidGrant('The API this grant was issued for no longer accepts this application.');
        }

        // What the application may carry for people here, when the API admits only granted ones: read
        // under the grant's lock, so a narrowing cannot miss the token about to be minted.
        $ceiling = $this->delegated->ceiling($client, $resourceServer, forIssuance: true);
        if ($ceiling === false) {
            return OAuth2Error::invalidGrant(
                'The API this grant was issued for no longer lets this application act for people.',
            );
        }

        $apiScopes = $ceiling ?? $resourceServer->permissionScopes();
        if ($resourceServer->enforcePolicies) {
            $held = $this->roles->permissionsHeld($user, $resourceServer->id, $organization);
            if ($held->isEmpty()) {
                // The authorization endpoint refused this person already; roles taken away
                // since then make the grant worthless rather than a token for nothing.
                return OAuth2Error::invalidGrant(
                    'The account no longer holds any permission on the API this grant was issued for.',
                );
            }
            $apiScopes = $apiScopes->intersect($held);
        }

        return $authorized->intersect($this->supportedScopes->union($apiScopes));
    }
}
