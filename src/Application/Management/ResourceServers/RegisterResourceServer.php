<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\ResourceServers;

use Clavia\Application\Management\MfaPolicies;
use Clavia\Application\Management\PolicyCannotBeMet;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\ResourceServer\Event\ResourceServerRegistered;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\SecretGenerator;

/**
 * `POST /api/v1/resource-servers`: register an API.
 *
 * Never a system API: that marks an API this server depends on, which cannot then be
 * deleted, and only provisioning on the machine may create one.
 */
final readonly class RegisterResourceServer
{
    public function __construct(
        private ResourceServerRepository $resourceServers,
        private SecretGenerator $secrets,
        private Clock $clock,
        private DomainEvents $events,
        private MfaPolicies $policies,
        private TransactionManager $transactions,
    ) {
    }

    /**
     * @throws InvalidValue
     * @throws AlreadyExists     When an API is already registered with the identifier.
     * @throws PolicyCannotBeMet When the MFA policy asks for what this server has turned off.
     */
    public function __invoke(NewResourceServer $new): ResourceServer
    {
        NewResourceServer::checkIdentifier($new->identifier);
        $format = NewResourceServer::accessTokenFormat($new->accessTokenFormat);
        $mfaPolicy = $this->policies->named($new->mfaPolicy);
        $userAccess = NewResourceServer::userAccess($new->userAccess);

        $resourceServer = ResourceServer::register(
            ResourceServerId::generate($this->secrets),
            Audience::fromString($new->identifier),
            $new->name,
            NewResourceServer::permissions($new->permissions),
            $this->clock->now(),
            enforcePolicies: $new->enforcePolicies,
            allowSkippingConsent: $new->allowSkippingConsent,
            accessTokenFormat: $format,
            mfaPolicy: $mfaPolicy,
            allowOpenlyRegisteredClients: $new->allowOpenlyRegisteredClients,
            userAccess: $userAccess,
        );
        $this->transactions->transactional(function () use ($resourceServer): void {
            $this->resourceServers->save($resourceServer);
            $this->events->dispatch(new ResourceServerRegistered($resourceServer));
        });

        return $resourceServer;
    }
}
