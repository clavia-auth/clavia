<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\Consent;

use Clavia\Application\Authentication\EndUser;
use Clavia\Application\Clients\VettedClients;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Shared\ScopeSet;
use Clavia\Domain\Shared\Url;

/**
 * `GET /auth/consent`: what the screen shows for a request on hold.
 *
 * For an application nobody vetted (docs/design/open-client-registration.md §5.3), the screen says so
 * before anything else, and names the host the browser will be sent to, or says it runs on this device.
 *
 * Only what means something is shown: an OpenID Connect scope this server supports, or a
 * permission the named API defines. Anything else was refused at the authorization
 * endpoint and never reaches here.
 */
final readonly class DescribeConsent
{
    /**
     * @param ScopeSet $supportedScopes The OIDC scopes this server issues.
     */
    public function __construct(
        private HeldConsents $held,
        private ScopeSet $supportedScopes,
        private VettedClients $vetted,
        private OrganizationRepository $organizations,
    ) {
    }

    /**
     * @return ConsentScreen|null Null when the handle stands for nothing the signed-in person may decide.
     */
    public function __invoke(#[\SensitiveParameter] string $handle, EndUser $endUser): ?ConsentScreen
    {
        $held = $this->held->find($handle, $endUser);
        if ($held === null) {
            return null;
        }

        $pending = $held->pending;
        $vetted = $this->vetted->isVetted($held->client->id);
        // RFC 7591 §5: the one fact the registrant cannot choose freely is where a code goes. Printed as
        // the URI writes it (an IDN stays in its A-label form), so a lookalike shows as one.
        $redirect = $vetted ? null : Url::fromString($pending->redirectUri);

        return new ConsentScreen(
            $held->client->name === '' ? $held->client->id->value : $held->client->name,
            $held->user->email,
            ScopeDescriptions::oidc($pending->scope, $this->supportedScopes),
            $held->api === null ? null : ScopeDescriptions::api($held->api, $pending->scope),
            $held->client->redirectOrigins(),
            $vetted,
            $redirect === null || $redirect->isLoopback() ? null : $redirect->host(),
            // Within which organisation it acts for them (docs/design/multi-tenancy-organisations.md §5.1).
            $pending->organizationId === null
                ? null
                : $this->organizations->find($pending->organizationId)?->displayName,
        );
    }
}
