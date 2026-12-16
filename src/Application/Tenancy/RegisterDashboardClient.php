<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Application\Management\Clients\KeySetUrlRefused;
use Clavia\Application\Management\Clients\KeySetUrlRegistration;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Client\BackChannelLogout;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\ClientType;
use Clavia\Domain\Client\Event\ClientChanged;
use Clavia\Domain\Client\Event\ClientRegistered;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\Client\InitiateLoginUri;
use Clavia\Domain\Client\ResponseType;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\Url;

/**
 * The dashboard's client in the tenant in scope (docs/design/multi-tenancy-organisations.md §2, §5.7, #510): one
 * deployment of the dashboard serves every tenant on its management host, and signs people in through that tenant
 * with this client, `clavia-dashboard`, authenticated by the dashboard's key (`private_key_jwt`, its keys at
 * `CLAVIA_DASHBOARD_JWKS_URI`), never by a secret per tenant.
 *
 * First-party and confidential, with the code flow and refresh tokens; its redirect, post-logout and back-channel
 * logout URIs (`sid` required) and the URI a stale sign-in restarts at are on this tenant's management host alone, so
 * no other tenant's dashboard can use it. Made, or brought back to this shape, at once: the connections an operator
 * enabled are kept. A secret it held before proves nothing once it authenticates by key.
 */
final readonly class RegisterDashboardClient
{
    public const string CLIENT_ID = 'clavia-dashboard';

    public const string NAME = 'Clavia dashboard';

    /** The prefix the dashboard is served under on a management host: its `basePath`, and Caddy's route. */
    public const string PATH = '/dashboard';

    /** @param string|null $jwksUri `CLAVIA_DASHBOARD_JWKS_URI`; null declines. */
    public function __construct(
        private ClientRepository $clients,
        private KeySetUrlRegistration $keySetUrls,
        private CurrentHosts $tenant,
        private TransactionManager $transactions,
        private DomainEvents $events,
        private Clock $clock,
        private ?string $jwksUri,
    ) {
    }

    /** Whether a dashboard key URL is configured, so a dashboard client can be registered. */
    public function isConfigured(): bool
    {
        return $this->jwksUri !== null && $this->jwksUri !== '';
    }

    /**
     * @return bool Whether it was made now, rather than brought back to its shape.
     *
     * @throws DashboardClientDeclined Without `CLAVIA_DASHBOARD_JWKS_URI`.
     * @throws KeySetUrlRefused        When that URL is not one this server may read keys at.
     */
    public function __invoke(): bool
    {
        if (! $this->isConfigured()) {
            throw new DashboardClientDeclined();
        }
        $jwksUri = $this->keySetUrls->of($this->jwksUri);
        $base = 'https://' . $this->tenant->hosts()->managementHost . self::PATH;
        $id = ClientId::fromString(self::CLIENT_ID);

        return $this->transactions->transactional(function () use ($id, $base, $jwksUri): bool {
            $existing = $this->clients->lockForChange($id);
            $client = Client::register(
                $id,
                self::NAME,
                ClientType::Confidential,
                ClientAuthMethod::PrivateKeyJwt,
                null,
                [Url::fromString($base . '/auth/callback')],
                [GrantType::AuthorizationCode, GrantType::RefreshToken],
                [ResponseType::Code],
                $existing->createdAt ?? $this->clock->now(),
                [Url::fromString($base . '/signed-out')],
                // Operators sign in with a password; other connections an operator enabled are kept.
                $existing->connections ?? [ConnectionName::defaultPool()],
                new BackChannelLogout(Url::fromString($base . '/auth/backchannel-logout'), sessionRequired: true),
                initiateLoginUri: InitiateLoginUri::fromString($base . '/auth/sign-in'),
                jwksUri: $jwksUri,
            );
            $this->clients->save($client);
            $this->events->dispatch($existing === null
                ? new ClientRegistered($client)
                : new ClientChanged($id, ['token_endpoint_auth_method', 'jwks_uri', 'redirect_uris']));

            return $existing === null;
        });
    }
}
