<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Clients\Registration;

use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\Event\ClientDeleted;
use Clavia\Domain\Client\Registration\ClientRegistrationRepository;
use Clavia\Domain\Shared\Clock;

/**
 * Deletes the self-registered clients nobody uses (docs/design/dynamic-client-registration.md §5.4,
 * docs/design/open-client-registration.md §5.5), in three passes. Run daily (`clavia clients:purge-unused`),
 * whether registration is on or not:
 *
 * 1. the clients an initial access token let in, never issued a token
 *    `CLAVIA_CLIENT_REGISTRATION_UNUSED_LIFETIME` days after they registered: one used once is kept for good,
 *    since an operator let it in;
 * 2. the clients nobody vetted, never issued a token `CLAVIA_CLIENT_REGISTRATION_OPEN_UNUSED_LIFETIME` days
 *    after they registered;
 * 3. the clients nobody vetted, not issued a token for `CLAVIA_CLIENT_REGISTRATION_OPEN_IDLE_LIFETIME` days:
 *    software registering per installation leaves one behind each time, and anybody can sign themselves in
 *    once to keep a client. The settings keep that longer than a refresh token's idle lifetime, so no live
 *    refresh token goes with it.
 *
 * Reads registration rows only, so an operator's client is never reached. Each client is deleted as the
 * Management API deletes one, its tokens and consents with it, in its own transaction, with its own
 * `ClientDeleted` in the trail, the system as the actor.
 */
final readonly class PurgeUnusedRegistrations
{
    /**
     * @param positive-int $lifetimeDays           `CLAVIA_CLIENT_REGISTRATION_UNUSED_LIFETIME`.
     * @param positive-int $openUnusedLifetimeDays `CLAVIA_CLIENT_REGISTRATION_OPEN_UNUSED_LIFETIME`.
     * @param positive-int $openIdleLifetimeDays   `CLAVIA_CLIENT_REGISTRATION_OPEN_IDLE_LIFETIME`.
     */
    public function __construct(
        private ClientRegistrationRepository $registrations,
        private ClientRepository $clients,
        private TransactionManager $transactions,
        private Clock $clock,
        private DomainEvents $events,
        private int $lifetimeDays,
        private int $openUnusedLifetimeDays,
        private int $openIdleLifetimeDays,
    ) {
    }

    public function __invoke(): PurgedRegistrations
    {
        $now = $this->clock->now();

        return new PurgedRegistrations(
            $this->delete($this->registrations->neverUsedSince($now->modify(sprintf('-%d days', $this->lifetimeDays)))),
            $this->delete($this->registrations->openNeverUsedSince(
                $now->modify(sprintf('-%d days', $this->openUnusedLifetimeDays)),
            )),
            $this->delete($this->registrations->openIdleSince(
                $now->modify(sprintf('-%d days', $this->openIdleLifetimeDays)),
            )),
        );
    }

    /**
     * @param list<ClientId> $clientIds
     *
     * @return non-negative-int The clients deleted.
     */
    private function delete(array $clientIds): int
    {
        $deleted = 0;
        foreach ($clientIds as $clientId) {
            // One client at a time: one that cannot be deleted leaves the others to their turn.
            $gone = $this->transactions->transactional(function () use ($clientId): bool {
                $client = $this->clients->find($clientId);
                if ($client === null) {
                    return false;
                }
                $this->clients->delete($client->id);
                $this->events->dispatch(new ClientDeleted($client));

                return true;
            });
            if ($gone) {
                ++$deleted;
            }
        }

        return $deleted;
    }
}
