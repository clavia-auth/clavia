<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Provisioning;

use Clavia\Application\Clients\VettedClients;
use Clavia\Application\Management\NotFound;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\ResourceServer\ClientGrant;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Clavia\Domain\ResourceServer\Event\ClientAccessGranted;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\ResourceServer\SubjectType;
use Clavia\Domain\ResourceServer\UserAccess;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\ScopeSet;
use DateTimeImmutable;

/**
 * Grant a client the scopes it may request from an API, as itself, or with a user grant, for the people it
 * acts for (docs/design/user-grants.md): `clavia clients:grant [--for-people]`.
 *
 * The shell's, and the Management API's through {@see \Clavia\Application\Management\ClientGrants\SetClientGrant},
 * which lets a person only, never on a system API: an endpoint a machine could write grants through
 * would let its caller widen its own access, which would make every other permission on this
 * server decorative. Escalation should take access to the deployment, not a leaked token.
 *
 * Replaces what the client held on that API rather than adding to it: the command
 * states what the client should have, so running it with fewer scopes takes the others
 * away, and revokes the tokens the client holds there as itself.
 */
final readonly class GrantClientAccess
{
    public function __construct(
        private ClientRepository $clients,
        private ResourceServerRepository $resourceServers,
        private ClientGrantRepository $clientGrants,
        private Clock $clock,
        private DomainEvents $events,
        private AccessTokenRepository $tokens,
        private VettedClients $vetted,
        private TransactionManager $transactions,
    ) {
    }

    /**
     * @param ScopeSet|null $scopes Null for every permission the API defines.
     *
     * @throws NotFound     When the client or the API does not exist.
     * @throws InvalidValue When the API does not define one of the scopes, the client is not
     *                      registered for a grant that could use it, a third-party client would be
     *                      granted a system API, or an unvetted one an API that does not accept it.
     */
    public function __invoke(
        ClientId $clientId,
        Audience $audience,
        ?ScopeSet $scopes = null,
        SubjectType $subject = SubjectType::Client,
    ): ClientGrant {
        $client = $this->clients->find($clientId) ?? throw NotFound::of('client');
        $resourceServer = $this->resourceServers->findByIdentifier($audience) ?? throw NotFound::of('API');

        // A grant it could never redeem: refused where the mistake is made.
        if ($subject === SubjectType::Client && ! $client->mayUseGrant(GrantType::ClientCredentials)) {
            throw new InvalidValue(sprintf(
                "The client '%s' is not registered for the client credentials grant.",
                $client->id->value,
            ));
        }
        if (
            $subject === SubjectType::User
            && ! $client->mayUseGrant(GrantType::AuthorizationCode)
            && ! $client->mayUseGrant(GrantType::DeviceCode)
        ) {
            throw new InvalidValue(sprintf(
                "The client '%s' acts for nobody: it is registered for neither the authorization code nor the "
                . 'device grant.',
                $client->id->value,
            ));
        }
        if ($subject === SubjectType::User && ! $this->vetted->mayReach($client->id, $resourceServer)) {
            throw new InvalidValue(sprintf(
                "The client '%s' registered itself, and the API '%s' does not accept such applications.",
                $client->id->value,
                $resourceServer->identifier->value,
            ));
        }

        if ($resourceServer->isSystem && ! $client->isFirstParty()) {
            // The server's own API administers this very deployment: an outsider's machine
            // never gets near it, however it is configured.
            throw new InvalidValue(sprintf(
                "The client '%s' is third-party: it cannot be granted the system API '%s'.",
                $client->id->value,
                $resourceServer->identifier->value,
            ));
        }

        return $this->transactions->transactional(
            function () use ($client, $resourceServer, $scopes, $subject, $audience): ClientGrant {
                $now = $this->clock->now();
                $previous = $this->clientGrants->find($client->id, $resourceServer->id, $subject)?->scopes;
                $grant = ClientGrant::grant(
                    $client->id,
                    $resourceServer,
                    $scopes ?? $resourceServer->permissionScopes(),
                    $now,
                    $subject,
                );
                $this->clientGrants->save($grant);
                if ($previous !== null && ! $previous->without($grant->scopes)->isEmpty()) {
                    // Narrowed: the tokens it holds there may carry what it no longer holds, and taking access
                    // away takes effect now for every token this server can recall
                    // (docs/design/client-grants.md §2).
                    $this->withdrawTokens($client->id, $resourceServer, $subject, $now);
                }
                $this->events->dispatch(new ClientAccessGranted($grant, $audience, $previous));

                return $grant;
            },
        );
    }

    /**
     * Revoke the live tokens a grant being narrowed or removed stood behind: the client's own on that API, or
     * those it holds there for people, when the API reads user grants at all (docs/design/user-grants.md §2).
     */
    public function withdrawTokens(
        ClientId $client,
        ResourceServer $api,
        SubjectType $subject,
        DateTimeImmutable $now,
    ): void {
        if ($subject === SubjectType::Client) {
            $this->tokens->revokeIssuedToClient($client, $api->identifier, $now);
        } elseif ($api->userAccess === UserAccess::Granted) {
            $this->tokens->revokeHeldForPeople($client, $api->identifier, $now);
        }
    }
}
