<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2;

use Clavia\Application\Clients\VettedClients;
use Clavia\Domain\Client\Client;
use Clavia\Domain\OAuth2\OAuth2Error;
use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationName;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Organization\OrganizationUsage;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\ScopeSet;

/**
 * Reads `scope`, `audience` and `organization` from a request for a person's tokens — the authorization
 * endpoint's, PAR's and the device authorization endpoint's alike, so they cannot disagree
 * about what may be asked for.
 */
final readonly class ReadRequestedAccess
{
    /**
     * @param ScopeSet $supportedScopes What may be requested without naming an API: the OIDC scopes.
     */
    public function __construct(
        private ResourceServerRepository $resourceServers,
        private ScopeSet $supportedScopes,
        private VettedClients $vetted,
        private DelegatedAccess $delegated,
        private OrganizationRepository $organizations,
    ) {
    }

    /**
     * @throws OAuth2Error `invalid_request` for a malformed audience, `invalid_target` for an unknown
     *                     one, `access_denied` for a third-party application naming a system API or an
     *                     unvetted one naming an API that does not accept it, or one without a user
     *                     grant naming an API that admits only granted applications; `invalid_scope`
     *                     for a malformed scope, one nothing defines, or one beyond the user grant;
     *                     `invalid_request` for an `organization` the client may not name, or no organisation
     *                     has, or for a system API whatever the client's usage.
     */
    public function __invoke(RequestParameters $parameters, Client $client): RequestedAccess
    {
        $organization = $this->organization($parameters, $client);
        $target = $this->target($parameters);
        if ($target !== null && $target->isSystem && ! $client->isFirstParty()) {
            // The server's own API — its users, its applications, its roles — is for the
            // operator's applications only: an outsider's application gets no token for it
            // on anybody's behalf, whatever the person would agree to.
            throw OAuth2Error::accessDenied('Third-party applications cannot access this API.');
        }
        // The server's own APIs answer for the whole tenant, never for one organisation: a role given within an
        // organisation must not count towards them (docs/design/multi-tenancy-organisations.md §5.1). So no request
        // for one is for an organisation, an application requiring one included.
        if (
            $target !== null
            && $target->isSystem
            && ($organization !== null || $client->organizationUsage === OrganizationUsage::Require)
        ) {
            throw OAuth2Error::invalidRequest("This API is the tenant's own: no organization is named for it.");
        }
        // An application nobody vetted reaches only the APIs that accept it
        // (docs/design/open-client-registration.md §5.2): refused before anyone signs in.
        if (! $this->vetted->mayReach($client->id, $target)) {
            throw OAuth2Error::accessDenied('This API does not accept applications that registered themselves.');
        }
        // On an API that admits only granted applications, one without a user grant is refused here too,
        // before anyone signs in (docs/design/user-grants.md §5.1).
        $ceiling = $target === null ? null : $this->delegated->ceiling($client->id, $target, forIssuance: false);
        if ($ceiling === false) {
            throw OAuth2Error::accessDenied('This API does not let this application act for people.');
        }

        try {
            $scope = ScopeSet::fromString($parameters->get('scope') ?? '');
        } catch (InvalidValue) {
            throw OAuth2Error::invalidScope('The requested scope is malformed.');
        }

        // An unknown scope fails outright rather than being dropped. RFC 6749 §3.3 allows
        // either; failing surfaces a client's misconfiguration instead of silently issuing
        // a token weaker than the one it asked for. What is known: the OIDC scopes, and the
        // permissions of the API named in `audience`.
        $known = $target === null
            ? $this->supportedScopes
            : $this->supportedScopes->union($target->permissionScopes());
        $unknown = $scope->without($known);
        if (! $unknown->isEmpty()) {
            throw OAuth2Error::invalidScope(sprintf(
                '%s does not define: %s.',
                $target === null ? 'This server' : sprintf("The API '%s'", $target->identifier->value),
                $unknown->toString(),
            ));
        }

        // What the API defines but the application's user grant does not name is its operator's
        // decision, refused where it is asked for, as an undefined scope is. The OIDC scopes are never
        // capped: they describe the person, who consents to them.
        if ($target !== null && $ceiling !== null) {
            $beyond = $scope->intersect($target->permissionScopes())->without($ceiling);
            if (! $beyond->isEmpty()) {
                throw OAuth2Error::invalidScope(sprintf(
                    "The application is not granted on the API '%s': %s.",
                    $target->identifier->value,
                    $beyond->toString(),
                ));
            }
        }

        return new RequestedAccess($scope, $target, $organization);
    }

    /**
     * The organisation the request is for (docs/design/multi-tenancy-organisations.md §5.1, step 1), named by its id or
     * its name; null when it names none. Whether the person belongs to it is asked once they are known, never before.
     *
     * @throws OAuth2Error `invalid_request` when the client's requests name none (`organization_usage: deny`), or no
     *                     organisation has that id or name: names are not secret, and an application sending a wrong
     *                     one is told.
     */
    private function organization(RequestParameters $parameters, Client $client): ?Organization
    {
        $named = $parameters->get('organization');
        if ($named === null) {
            return null;
        }
        if ($client->organizationUsage === OrganizationUsage::Deny) {
            throw OAuth2Error::invalidRequest("This client's requests name no organization.");
        }
        try {
            $organization = $this->organizations->find(OrganizationId::fromString($named));
        } catch (InvalidValue) {
            $organization = null;
        }
        if ($organization === null) {
            try {
                $organization = $this->organizations->findByName(OrganizationName::fromString($named));
            } catch (InvalidValue) {
                $organization = null;
            }
        }

        return $organization ?? throw OAuth2Error::invalidRequest('No organization has this id or name.');
    }

    /**
     * The API named in `audience`, whose permissions may then be asked for; null when the
     * request names none and asks for the OIDC scopes alone.
     *
     * `audience` rather than RFC 8707's `resource`: single-valued, as the hosted providers
     * spell it, and the value the token's `aud` becomes. An unknown one is RFC 8707's
     * `invalid_target` nonetheless — the same failure, and a registered code for it.
     *
     * @throws OAuth2Error
     */
    private function target(RequestParameters $parameters): ?ResourceServer
    {
        $value = $parameters->get('audience');
        if ($value === null) {
            return null;
        }

        try {
            $audience = Audience::fromString($value);
        } catch (InvalidValue) {
            throw OAuth2Error::invalidRequest("Invalid 'audience'.");
        }

        return $this->resourceServers->findByIdentifier($audience)
            ?? throw OAuth2Error::invalidTarget('No API is registered with this audience.');
    }
}
