<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support;

use Clavia\Adapter\Secondary\Http\OutboundUrlPolicy;
use Clavia\Application\Audit\AuditContext;
use Clavia\Application\Authentication\Account\AccountMail;
use Clavia\Application\Authentication\Account\PasswordScreen;
use Clavia\Application\Authentication\Account\SendAccountLink;
use Clavia\Application\Authentication\EmailSendLimit;
use Clavia\Application\Clients\RegisterMachineClient;
use Clavia\Application\Clients\VettedClients;
use Clavia\Application\Connection\Saml\GenerateServiceProviderKeys;
use Clavia\Application\Development\SeedDevelopmentTenant;
use Clavia\Application\Management\Clients\KeySetUrlRegistration;
use Clavia\Application\Management\Provisioning\AssignRole;
use Clavia\Application\Management\Provisioning\EnsureRole;
use Clavia\Application\Management\Provisioning\GrantClientAccess;
use Clavia\Application\Management\Provisioning\RegisterManagementApi;
use Clavia\Application\Management\Users\CreateUser;
use Clavia\Application\Management\Users\SendPasswordLink;
use Clavia\Application\Oidc\Keys\GenerateEncryptionKeys;
use Clavia\Application\Oidc\Keys\GenerateSigningKey;
use Clavia\Application\Tenancy\CreateTenant;
use Clavia\Application\Tenancy\DeleteTenant;
use Clavia\Application\Tenancy\ReadTenants;
use Clavia\Application\Tenancy\RegisterDashboardClient;
use Clavia\Application\Tenancy\RenameTenant;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Application\Tenancy\TenantSetUp;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Shared\SecretGenerator;
use ClaviaTest\Support\Fake\FakeBreachedPasswords;
use ClaviaTest\Support\Fake\FakeDecisionEngine;
use ClaviaTest\Support\Fake\FakePasswordHasher;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryAccessTokenRepository;
use ClaviaTest\Support\Fake\InMemoryAccountLinkStore;
use ClaviaTest\Support\Fake\InMemoryAttemptCounter;
use ClaviaTest\Support\Fake\InMemoryClientGrantRepository;
use ClaviaTest\Support\Fake\InMemoryClientRegistrationRepository;
use ClaviaTest\Support\Fake\InMemoryClientRepository;
use ClaviaTest\Support\Fake\InMemoryConnectionRepository;
use ClaviaTest\Support\Fake\InMemoryDomainEvents;
use ClaviaTest\Support\Fake\InMemoryEncryptionKeys;
use ClaviaTest\Support\Fake\InMemoryResourceServerRepository;
use ClaviaTest\Support\Fake\InMemoryRoleRepository;
use ClaviaTest\Support\Fake\InMemoryServiceProviderKeys;
use ClaviaTest\Support\Fake\InMemorySigningKeyCertificates;
use ClaviaTest\Support\Fake\InMemorySigningKeys;
use ClaviaTest\Support\Fake\InMemoryTenantRepository;
use ClaviaTest\Support\Fake\InMemoryTransactionManager;
use ClaviaTest\Support\Fake\InMemoryUserRepository;
use ClaviaTest\Support\Fake\RecordingMailer;
use ClaviaTest\Support\Fake\SeededRandomSource;

/**
 * The tenants' use cases over the in-memory doubles, each kept apart per tenant by the one scope they share,
 * as the container wires them over the real adapters: for the use cases' unit tests and the console's.
 */
final class TenantLifecycle
{
    public readonly TenantScope $scope;
    public readonly FrozenClock $clock;
    public readonly InMemoryDomainEvents $events;
    public readonly InMemoryTenantRepository $tenants;
    public readonly InMemoryUserRepository $users;
    public readonly InMemoryClientRepository $clients;
    public readonly InMemoryConnectionRepository $connections;
    public readonly InMemoryResourceServerRepository $apis;
    public readonly InMemoryRoleRepository $roles;
    public readonly InMemorySigningKeys $signingKeys;
    public readonly FakeDecisionEngine $engine;
    public readonly RecordingMailer $mailer;
    public readonly AuditContext $audit;
    public readonly ReadTenants $read;
    public readonly CreateTenant $create;
    public readonly RenameTenant $rename;
    public readonly DeleteTenant $delete;

    public readonly RegisterDashboardClient $dashboard;

    /** @param string|null $dashboardJwksUri Where the dashboard's keys are; null for no dashboard client. */
    public function __construct(bool $mailCanBeSent = true, ?string $dashboardJwksUri = null)
    {
        $this->scope = TestTenancy::scope();
        $scope = $this->scope;
        $this->clock = new FrozenClock();
        $this->events = new InMemoryDomainEvents();
        $this->tenants = new InMemoryTenantRepository();
        $this->users = new InMemoryUserRepository()->inScopeOf($scope);
        $this->clients = new InMemoryClientRepository()->inScopeOf($scope);
        $this->connections = new InMemoryConnectionRepository($this->clients)->inScopeOf($scope);
        $grants = new InMemoryClientGrantRepository()->inScopeOf($scope);
        $this->apis = new InMemoryResourceServerRepository($grants)->inScopeOf($scope);
        $this->roles = new InMemoryRoleRepository($this->apis, $this->users)->inScopeOf($scope);
        $this->signingKeys = new InMemorySigningKeys($this->clock)->inScopeOf($scope);
        $this->engine = new FakeDecisionEngine();
        $this->mailer = new RecordingMailer($mailCanBeSent);
        $this->audit = new AuditContext();
        $transactions = new InMemoryTransactionManager();
        $random = new SeededRandomSource(488);
        $secrets = new SecretGenerator($random);
        $hasher = new FakePasswordHasher();

        $setUp = new TenantSetUp(
            $this->connections,
            new RegisterManagementApi($this->apis, $transactions, $secrets, $this->clock, $scope, $this->events),
            null,
            new GenerateSigningKey(
                $this->signingKeys,
                $transactions,
                $this->clock,
                SigningAlgorithm::RS256,
                $this->events,
                new InMemorySigningKeyCertificates($this->signingKeys)->inScopeOf($scope),
            ),
            new GenerateEncryptionKeys(
                new InMemoryEncryptionKeys($this->clock)->inScopeOf($scope),
                $transactions,
                $this->clock,
                $this->events,
            ),
            new GenerateServiceProviderKeys(
                new InMemoryServiceProviderKeys()->inScopeOf($scope),
                $transactions,
                $this->clock,
                $this->events,
            ),
            new RegisterMachineClient($this->clients, $hasher, $secrets, $this->clock, $this->events, $transactions),
            new GrantClientAccess(
                $this->clients,
                $this->apis,
                $grants,
                $this->clock,
                $this->events,
                new InMemoryAccessTokenRepository()->inScopeOf($scope),
                new VettedClients(new InMemoryClientRegistrationRepository()->inScopeOf($scope)),
                $transactions,
            ),
            new CreateUser(
                $this->users,
                $hasher,
                new PasswordScreen(new FakeBreachedPasswords()),
                $random,
                $this->clock,
                $this->connections,
                $this->events,
                $transactions,
            ),
            new EnsureRole($this->roles, $this->apis, $transactions, $secrets, $this->clock, $this->events),
            new AssignRole($this->roles, $this->users, $this->clock, $this->events, $transactions),
            $this->clock,
            $this->dashboard = new RegisterDashboardClient(
                $this->clients,
                new KeySetUrlRegistration(new OutboundUrlPolicy(false, static fn (): array => ['93.184.216.34'])),
                $scope,
                $transactions,
                $this->events,
                $this->clock,
                $dashboardJwksUri,
            ),
        );
        $invite = new SendPasswordLink(
            $this->users,
            $this->connections,
            new SendAccountLink(
                new InMemoryAccountLinkStore($this->clock)->inScopeOf($scope),
                new EmailSendLimit(new InMemoryAttemptCounter($this->clock), 5, 'account'),
                $this->mailer,
                new AccountMail('clavia.test', $scope, 86400, 1800),
                $secrets,
                86400,
                1800,
                TestMail::languages(),
            ),
            $this->mailer,
            $this->events,
        );

        $this->read = new ReadTenants($this->tenants, $scope, TestTenancy::instance());
        $this->create = new CreateTenant(
            $this->tenants,
            $scope,
            $setUp,
            $this->read,
            $invite,
            $transactions,
            $this->events,
            $this->audit,
            $this->clock,
            $random,
        );
        $this->rename = new RenameTenant($this->tenants, $scope, $this->read, $transactions, $this->events);
        $this->delete = new DeleteTenant(
            $this->tenants,
            $this->apis,
            $this->engine,
            $scope,
            $transactions,
            $this->events,
        );
    }

    public function seedTenant(bool $isDevelopment): SeedDevelopmentTenant
    {
        return new SeedDevelopmentTenant($this->read, $this->create, $isDevelopment);
    }
}
