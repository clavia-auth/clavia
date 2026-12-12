<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\ClientGrants;

use Clavia\Application\Management\Caller\ManagementCaller;
use Clavia\Application\Management\NotFound;
use Clavia\Application\Management\PersonRequired;
use Clavia\Application\Management\Provisioning\GrantClientAccess;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\ResourceServer\ClientGrant;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\ResourceServer\SubjectType;
use Clavia\Domain\ResourceServer\SystemApiProtected;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\ScopeSet;

/**
 * `PUT /api/v1/clients/{client_id}/grants/{resource_server_id}` (docs/design/client-grants.md §5.1): set what
 * a machine client may ask an API for, as itself, replacing what it held there. And
 * `PUT /api/v1/clients/{client_id}/user-grants/{resource_server_id}` (docs/design/user-grants.md §5.3): what an
 * application may carry there for the people it acts for, read once the API admits only granted applications.
 *
 * Two guards keep the reason grants were shell-only. **A person only**: a machine's own token writes
 * nothing, whatever its scopes, so no token widens its own client's access. **Never a system API**: a grant
 * on the Management API or the Authorization API administers this deployment, and stays with
 * `clavia clients:grant`. The rest is {@see GrantClientAccess}'s, as the shell's: a client that uses client
 * credentials, scopes the API defines, and the client's tokens there revoked when the grant narrows.
 */
final readonly class SetClientGrant
{
    public function __construct(
        private ClientRepository $clients,
        private ResourceServerRepository $resourceServers,
        private GrantClientAccess $grant,
        private TransactionManager $transactions,
    ) {
    }

    /**
     * @throws PersonRequired     When the caller is a machine client acting as itself.
     * @throws NotFound           When the client or the API does not exist.
     * @throws SystemApiProtected When the API is a system one.
     * @throws UndefinedScopes    When the API does not define one of the scopes.
     * @throws InvalidValue       When the client does not use a grant the subject type could be used through,
     *                            or, registered by itself, may not reach the API.
     */
    public function __invoke(
        ManagementCaller $caller,
        ClientId $client,
        ResourceServerId $resourceServer,
        ScopeSet $scopes,
        SubjectType $subject = SubjectType::Client,
    ): DescribedClientGrant {
        if ($caller->userId === null) {
            throw PersonRequired::toWriteClientGrants();
        }
        if ($this->clients->find($client) === null) {
            throw NotFound::of('client');
        }
        $api = $this->resourceServers->find($resourceServer) ?? throw NotFound::of('API');
        if ($api->isSystem) {
            throw SystemApiProtected::grants($api, $subject);
        }
        $undefined = $scopes->without($api->permissionScopes());
        if (! $undefined->isEmpty()) {
            throw UndefinedScopes::on($api, $undefined);
        }

        // The grant, the tokens it revokes and its audit event, together or not at all.
        $grant = $this->transactions->transactional(
            fn (): ClientGrant => ($this->grant)($client, $api->identifier, $scopes, $subject),
        );

        return new DescribedClientGrant($grant, $api);
    }
}
