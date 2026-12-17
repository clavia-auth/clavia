<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\Device;

use Clavia\Application\Authentication\EndUser;
use Clavia\Application\Authentication\Mfa\AskForStrongerSignIn;
use Clavia\Application\Connection\ConnectionAccess;
use Clavia\Application\Port\DeviceAuthorizationStore;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Authentication\AuthenticationRequirement;
use Clavia\Domain\Consent\ConsentRepository;
use Clavia\Domain\Consent\UserConsent;
use Clavia\Domain\OAuth2\Event\DeviceRequestApproved;
use Clavia\Domain\OAuth2\Event\DeviceRequestRefused;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Rbac\RoleRepository;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Clock;

/**
 * `POST /auth/device`: the person allows the device, or refuses it.
 *
 * What `/oauth2/authorize` checks before a code exists is checked before an approval is
 * recorded: the session counts for the application only through a connection it
 * enables, and on an API that enforces roles the person holds something there (the
 * scope is narrowed to their roles again when the device redeems, as at every
 * issuance). An approval is recorded as a consent too — the device flow always asks —
 * so it is visible to operators and withdrawable like any other.
 *
 * And, as at the authorization endpoint, the application's and the API's MFA policies
 * (docs/design/mfa-policies.md §5.4): allowing on one factor where more are required sends
 * the person to give another, or to set one up, and back to the same code; a passkey, where one
 * is asked for (docs/design/passkey-policies.md §5.6). {@see AskForStrongerSignIn} orders it, as
 * at the authorization endpoint. A device request
 * has no `acr_values`.
 */
final readonly class DecideDeviceRequest
{
    public function __construct(
        private PendingDeviceRequests $pending,
        private DeviceAuthorizationStore $store,
        private ConnectionAccess $connections,
        private ResourceServerRepository $resourceServers,
        private RoleRepository $roles,
        private ConsentRepository $consents,
        private AskForStrongerSignIn $strongerSignIn,
        private Clock $clock,
        private DomainEvents $events,
        private TransactionManager $transactions,
        private OrganizationRepository $organizations,
    ) {
    }

    /**
     * @return DeviceDecided|DeviceSignInRequired|DeviceStrongerSignInRequired|null Null when the code stands
     *         for nothing to decide.
     */
    public function __invoke(
        string $typed,
        EndUser $endUser,
        bool $allow,
    ): DeviceDecided|DeviceSignInRequired|DeviceStrongerSignInRequired|null {
        $found = $this->pending->find($typed);
        if ($found === null) {
            return null;
        }
        [$request, $client] = $found;
        $clientName = $client->name === '' ? $client->id->value : $client->name;

        $session = $endUser->session;
        if ($session !== null && ! $this->connections->allows($client, $session->connection)) {
            return new DeviceSignInRequired($client->id, $request->userCode->value);
        }

        $api = $request->audience === null ? null : $this->resourceServers->findByIdentifier($request->audience);
        $requirement = AuthenticationRequirement::none()
            ->withMinimum($client->mfaPolicy->level())
            ->withMinimum($api?->mfaPolicy->level());
        if ($allow && ! $requirement->isMetBy($session->methods ?? [])) {
            // Back to the same code once the session is enough: the person allows it again.
            $returnTo = '/auth/device?' . http_build_query(['user_code' => $request->userCode->value]);

            return new DeviceStrongerSignInRequired(
                $session === null ? null : ($this->strongerSignIn)($session, $requirement, $returnTo, $client->id),
            );
        }

        $now = $this->clock->now();
        // Only a member is answered for an organisation (docs/design/multi-tenancy-organisations.md §5.1).
        $notAMember = $allow
            && $request->organizationId !== null
            && ! $this->organizations->isMember($request->organizationId, $endUser->userId);
        $noPermission = $allow
            && ! $notAMember
            && $api !== null
            && $api->enforcePolicies
            && $this->roles->permissionsHeld($endUser->userId, $api->id, $request->organizationId)->isEmpty();

        if (! $allow || $noPermission || $notAMember) {
            $request->deny($endUser->userId, $now);
            $this->store->save($request);
            $this->events->dispatch(new DeviceRequestRefused(
                $endUser->userId,
                $client->id,
                $request->scope,
                $request->audience,
                $noPermission,
                $notAMember,
            ));

            return new DeviceDecided($clientName, false, $noPermission, $notAMember);
        }

        $this->transactions->transactional(function () use ($endUser, $client, $api, $request, $now): void {
            $given = $this->consents->find($endUser->userId, $client->id, $api?->id, $request->organizationId);
            $this->consents->save($given?->widenedBy($request->scope, $now) ?? UserConsent::give(
                $endUser->userId,
                $client->id,
                $api?->id,
                $request->scope,
                $now,
                $request->organizationId,
            ));
            // The device holds no session here: nothing to tell it about when the browser signs out.
            $request->approve($endUser->userId, $endUser->authentication()->withoutSession(), $now);
            $this->store->save($request);
            $this->events->dispatch(new DeviceRequestApproved(
                $endUser->userId,
                $client->id,
                $request->scope,
                $request->audience,
            ));
        });

        return new DeviceDecided($clientName, true);
    }
}
