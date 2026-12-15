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
use Clavia\Application\Management\NotFound;
use Clavia\Application\Management\PolicyCannotBeMet;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Claims\ClaimMappings;
use Clavia\Domain\ResourceServer\Event\ResourceServerChanged;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\ResourceServer\SystemApiProtected;
use Clavia\Domain\ResourceServer\UserAccess;
use Clavia\Domain\Shared\InvalidValue;

/**
 * `PATCH /api/v1/resource-servers/{resource_server_id}`: rename an API, replace the
 * permissions it defines, turn roles on or off for it, let first-party applications
 * skip the consent screen for it or not, or change the form of the access tokens issued
 * for it from the next token on. The identifier never changes —
 * it is the `aud` of every token already issued.
 *
 * A permission dropped from an API stops being issued on the next token, client grants
 * included: they are narrowed to what the API defines at issuance. Every role that
 * granted it stops granting it.
 *
 * Switching which applications may act for people to `granted` revokes, with the change, the
 * tokens held there for people by applications without a user grant (docs/design/user-grants.md
 * §5.4). A system API's is chosen from the shell only.
 */
final readonly class UpdateResourceServer
{
    public function __construct(
        private ResourceServerRepository $resourceServers,
        private DomainEvents $events,
        private MfaPolicies $policies,
        private TransactionManager $transactions,
        private WithdrawUngrantedTokens $withdraw,
    ) {
    }

    /**
     * @param string|null                     $name
     * @param list<PermissionDefinition>|null $permissions     The whole new set; null leaves it alone.
     * @param bool|null                       $enforcePolicies Null leaves it alone.
     * @param bool|null                       $allowSkippingConsent Null leaves it alone.
     * @param string|null                     $accessTokenFormat    `opaque` or `jwt`; null leaves it alone.
     * @param string|null                     $mfaPolicy            `optional`, `required` or `phishing_resistant`;
     *                                                              null leaves it alone.
     * @param ClaimMappings|null              $claims               The API's custom claims, replacing its own; null
     *                                                              leaves them alone.
     * @param bool|null                       $allowOpenlyRegisteredClients Whether applications nobody vetted
     *                                                              may hold its tokens; null leaves it alone.
     * @param string|null                     $userAccess           `all` or `granted`; null leaves it alone.
     *
     * @throws NotFound
     * @throws InvalidValue
     * @throws SystemApiProtected When the permissions of a system API would change, its roles be
     *                            turned off, it would ask for consent, or its user access be chosen.
     * @throws PolicyCannotBeMet  When the MFA policy asks for what this server has turned off.
     */
    public function __invoke(
        ResourceServerId $id,
        ?string $name,
        ?array $permissions,
        ?bool $enforcePolicies = null,
        ?bool $allowSkippingConsent = null,
        ?string $accessTokenFormat = null,
        ?string $mfaPolicy = null,
        ?ClaimMappings $claims = null,
        ?bool $allowOpenlyRegisteredClients = null,
        ?string $userAccess = null,
    ): ResourceServer {
        // Changed on the API as it is now, its row locked (#464): another change saved meanwhile is kept.
        return $this->transactions->transactional(function () use (
            $id,
            $name,
            $permissions,
            $enforcePolicies,
            $allowSkippingConsent,
            $accessTokenFormat,
            $mfaPolicy,
            $claims,
            $allowOpenlyRegisteredClients,
            $userAccess,
        ): ResourceServer {
            $resourceServer = $this->resourceServers->lockForChange($id) ?? throw NotFound::of('API');
            $admitting = $resourceServer->userAccess;

            if ($permissions !== null) {
                $resourceServer = $resourceServer->withPermissions(NewResourceServer::permissions($permissions));
            }
            if ($enforcePolicies !== null) {
                $resourceServer = $resourceServer->enforcingPolicies($enforcePolicies);
            }
            if ($allowSkippingConsent !== null) {
                $resourceServer = $resourceServer->allowingConsentSkip($allowSkippingConsent);
            }
            if ($accessTokenFormat !== null) {
                $resourceServer = $resourceServer->issuingAccessTokensAs(
                    NewResourceServer::accessTokenFormat($accessTokenFormat),
                );
            }
            if ($mfaPolicy !== null) {
                $resourceServer = $resourceServer->requiringMfa($this->policies->named($mfaPolicy));
            }
            if ($claims !== null) {
                $resourceServer = $resourceServer->withClaims($claims);
            }
            if ($allowOpenlyRegisteredClients !== null) {
                $resourceServer = $resourceServer->acceptingOpenlyRegisteredClients($allowOpenlyRegisteredClients);
            }
            if ($userAccess !== null) {
                if ($resourceServer->isSystem) {
                    throw SystemApiProtected::userAccess($resourceServer);
                }
                $resourceServer = $resourceServer->withUserAccess(NewResourceServer::userAccess($userAccess));
            }
            if ($name !== null) {
                $resourceServer = $resourceServer->renamed($name);
            }
            $changed = array_keys(array_filter([
                'name' => $name !== null,
                'permissions' => $permissions !== null,
                'enforce_policies' => $enforcePolicies !== null,
                'allow_skipping_consent' => $allowSkippingConsent !== null,
                'access_token_format' => $accessTokenFormat !== null,
                'mfa_policy' => $mfaPolicy !== null,
                'claims' => $claims !== null,
                'allow_openly_registered_clients' => $allowOpenlyRegisteredClients !== null,
                'user_access' => $userAccess !== null,
            ]));

            $this->resourceServers->save($resourceServer);
            if ($admitting === UserAccess::All && $resourceServer->userAccess === UserAccess::Granted) {
                ($this->withdraw)($resourceServer);
            }
            $this->events->dispatch(new ResourceServerChanged($resourceServer->id, $changed));

            return $resourceServer;
        });
    }
}
