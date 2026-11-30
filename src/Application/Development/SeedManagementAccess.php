<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Development;

use Clavia\Application\Management\NotFound;
use Clavia\Application\Management\Provisioning\AssignRole;
use Clavia\Application\Management\Provisioning\EnsureRole;
use Clavia\Application\Management\Provisioning\GrantClientAccess;
use Clavia\Application\Management\Provisioning\RegisterAuthorizationApi;
use Clavia\Application\Management\Provisioning\RegisterManagementApi;
use Clavia\Application\Port\PasswordHasher;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Authentication\MfaPolicy;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\ClientType;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Clock;
use LogicException;

/**
 * The second half of `seed-dev`: the Management API; a machine client granted every scope
 * on it, so a fresh checkout can call `/api/v1/*` straight away rather than merely ask for
 * a token it would be refused; and an Administrator role holding every management
 * permission, given to the development user — without it, the dashboard would let them
 * sign in and then refuse them a token, roles being always on for the Management API.
 *
 * The machine client's secret is a fixed, published value — printable on every rerun,
 * which a generated one could not be — and that is what makes this development-only.
 * Idempotent: the client keeps its fixed id, its grant rewritten to every scope the API
 * defines now; the role is found by name and given what it lacks.
 *
 * The Management API is set to require more than one factor (docs/design/mfa-policies.md §5.6),
 * so the dashboard's step-up is exercised in development as it should be in production. The
 * development user's address is verified, so they set a second factor up on the way.
 */
final readonly class SeedManagementAccess
{
    /**
     * Fixed, like the dashboard client's: a generated one would change at every `make reset`, and every `.env`
     * holding it would be refused at the token endpoint as `invalid_client` until it was copied again.
     */
    public const string CLIENT_ID = 'clavia-dev-machine';

    public const string CLIENT_NAME = 'Clavia development machine client';

    public const string CLIENT_SECRET = 'dev-m2m-secret-for-local-development-only';

    public const string ADMINISTRATOR_ROLE = 'Administrator';

    public function __construct(
        private ClientRepository $clients,
        private ResourceServerRepository $resourceServers,
        private RegisterManagementApi $registerManagementApi,
        /** Null where the deployment names no OpenFGA: there is then no Authorization API to register. */
        private ?RegisterAuthorizationApi $registerAuthorizationApi,
        private PasswordHasher $hasher,
        private Clock $clock,
        private GrantClientAccess $grantClientAccess,
        private EnsureRole $ensureRole,
        private AssignRole $assignRole,
        private TransactionManager $transactions,
        private bool $isDevelopment,
    ) {
    }

    /**
     * @param string $administrator The address of the account given the Administrator role.
     *
     * @throws LogicException When this is not a development deployment.
     * @throws NotFound       When there is no account with the address.
     */
    public function __invoke(string $administrator): SeededManagementAccess
    {
        if (! $this->isDevelopment) {
            throw new LogicException('Refusing to seed development data outside a development deployment.');
        }

        return $this->transactions->transactional(function () use ($administrator): SeededManagementAccess {
            $api = ($this->registerManagementApi)()->requiringMfa(MfaPolicy::Required);
            $this->resourceServers->save($api);

            // The second system API, where there is an engine behind it: a development deployment with
            // fine-grained authorization on has an API's own client to grant, and `clavia clients:grant` can
            // only grant what exists (#295).
            $authorization = $this->registerAuthorizationApi === null
                ? null
                : ($this->registerAuthorizationApi)()->identifier;

            [$client, $created] = $this->machineClient();

            $grant = ($this->grantClientAccess)($client->id, $api->identifier);

            ($this->ensureRole)(
                self::ADMINISTRATOR_ROLE,
                'Full access to the Clavia Management API.',
                $api->identifier,
            );
            ($this->assignRole)(self::ADMINISTRATOR_ROLE, $administrator);

            return new SeededManagementAccess(
                $api->identifier,
                $client->id,
                $created,
                $grant->scopes,
                $authorization,
            );
        });
    }

    /**
     * The machine client under {@see self::CLIENT_ID}, registered with the fixed secret or brought back to it.
     * A client of the same name under another id was seeded before the id was fixed: it is deleted, and its grant
     * goes with it, so `seed-dev` converts an existing development deployment rather than leaving two.
     *
     * @return array{Client, bool} the client, and whether it was registered now
     */
    private function machineClient(): array
    {
        $id = ClientId::fromString(self::CLIENT_ID);

        $earlier = $this->clients->findByName(self::CLIENT_NAME);
        if ($earlier !== null && ! $earlier->id->equals($id)) {
            $this->clients->delete($earlier->id);
        }

        $existing = $this->clients->find($id);
        $client = Client::register(
            $id,
            self::CLIENT_NAME,
            ClientType::Confidential,
            ClientAuthMethod::ClientSecretBasic,
            $this->hasher->hash(self::CLIENT_SECRET),
            [],
            [GrantType::ClientCredentials],
            [],
            $existing?->createdAt ?? $this->clock->now(),
        );
        $this->clients->save($client);

        return [$client, $existing === null];
    }
}
