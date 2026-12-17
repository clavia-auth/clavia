<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Tenancy;

use Clavia\Application\Management\Conflict;
use Clavia\Application\Management\ManagementPermission;
use Clavia\Application\Management\NotFound;
use Clavia\Application\Tenancy\CreatedTenant;
use Clavia\Application\Tenancy\DashboardClientDeclined;
use Clavia\Application\Tenancy\Invitation;
use Clavia\Application\Tenancy\RegisterDashboardClient;
use Clavia\Application\Tenancy\RegisterDashboardClients;
use Clavia\Application\Tenancy\SystemTenantRequired;
use Clavia\Domain\Audit\Actor;
use Clavia\Domain\Authentication\MfaPolicy;
use Clavia\Domain\Authorization\AuthorizationModel;
use Clavia\Domain\Authorization\AuthorizationSettings;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\Event\ClientChanged;
use Clavia\Domain\Connection\Connection;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Organization\OrganizationUsage;
use Clavia\Domain\Rbac\Role;
use Clavia\Domain\ResourceServer\Permission;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\PageRequest;
use Clavia\Domain\Shared\Url;
use Clavia\Domain\Tenancy\Event\TenantCreated;
use Clavia\Domain\Tenancy\Event\TenantDeleted;
use Clavia\Domain\Tenancy\Event\TenantRenamed;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\HeldScope;
use ClaviaTest\Support\TenantLifecycle;
use LogicException;
use PHPUnit\Framework\TestCase;

/** docs/design/multi-tenancy.md §5.3, §5.4: making, reading, renaming and deleting a tenant. */
final class TenantLifecycleTest extends TestCase
{
    private const string DASHBOARD_KEYS = 'https://management.clavia.test/dashboard/.well-known/jwks.json';

    private const string MODEL = '{"schema_version":"1.1","type_definitions":[{"type":"user"},{"type":"document",'
        . '"relations":{"viewer":{"this":{}}},"metadata":{"relations":{"viewer":{"directly_related_user_types":'
        . '[{"type":"user"}]}}}}]}';

    private TenantLifecycle $tenants;

    /** The system tenant's scope, held from set-up to tear-down, as the console's. */
    private HeldScope $held;

    #[\Override]
    protected function setUp(): void
    {
        $this->tenants = new TenantLifecycle();
        $this->held = HeldScope::enter($this->tenants->scope, TenantIdentity::system());
    }

    #[\Override]
    protected function tearDown(): void
    {
        $this->held->release();
    }

    public function testANewTenantStartsWithWhatAnyDeploymentHasInItsOwnScopeAlone(): void
    {
        $this->tenants->audit->actAs(Actor::person(UserId::fromString('6f1c1f0e-4f43-4c37-9c3b-8b0c6a1f2d10')));
        $created = $this->create('globex');

        self::assertSame('globex', $created->tenant->slug?->value);
        self::assertSame('https://auth.globex.clavia.test', $created->hosts->issuer);
        self::assertNull($created->invitation, 'Nobody was asked for.');
        self::assertCount(1, $this->tenants->events->ofType(TenantCreated::class));
        self::assertNotNull($this->tenants->audit->actor(), 'The operator acts again once the set-up is done.');

        $this->inTenant($created, function () use ($created): void {
            self::assertSame(
                ['email', 'github', 'google', 'password'],
                self::names($this->tenants->connections->all()),
            );
            $api = $this->tenants->apis->findByIdentifier(Audience::fromString(
                'https://management.globex.clavia.test/api/v1/',
            ));
            self::assertNotNull($api);
            self::assertTrue($api->isSystem);
            $scopes = array_map(
                static fn (Permission $permission): string => $permission->value->value,
                $api->permissions,
            );
            self::assertContains('read:users', $scopes);
            foreach (ManagementPermission::cases() as $permission) {
                if ($permission->isTheSystemTenants()) {
                    self::assertNotContains($permission->value, $scopes, 'Only the system tenant manages tenants.');
                }
            }
            self::assertNotNull($this->tenants->signingKeys->activeKey(), 'It signs with its own key.');
            self::assertNotNull($this->tenants->clients->find($created->bootstrapClient->client->id));
        });

        self::assertNull(
            $this->tenants->apis->findByIdentifier(
                Audience::fromString('https://management.globex.clavia.test/api/v1/'),
            ),
            "Nothing of it is the system tenant's.",
        );
        self::assertNull($this->tenants->clients->find($created->bootstrapClient->client->id));
    }

    public function testItsAdministratorIsMadeThereAndInvitedOnItsOwnHost(): void
    {
        $created = $this->create('globex', 'grace@globex.example');

        self::assertSame(Invitation::Sent, $created->invitation);
        $mail = $this->tenants->mailer->sent[0] ?? null;
        self::assertNotNull($mail);
        self::assertSame('grace@globex.example', $mail->to);
        $this->inTenant($created, function (): void {
            $grace = $this->tenants->users->findByEmail(
                ConnectionName::defaultPool(),
                'grace@globex.example',
            );
            self::assertNotNull($grace);
            self::assertNull($grace->passwordHash(), 'Chosen from the link alone.');
            self::assertSame(['Administrator'], array_map(
                static fn (Role $role): string => $role->name,
                $this->tenants->roles->rolesOf($grace->id),
            ));
        });
    }

    public function testAnInvitationThatCannotGoIsSaidAndTheTenantKept(): void
    {
        $this->held->release();
        $this->tenants = new TenantLifecycle(mailCanBeSent: false);
        $this->held = HeldScope::enter($this->tenants->scope, TenantIdentity::system());

        $created = $this->create('globex', 'grace@globex.example');

        self::assertSame(Invitation::Failed, $created->invitation);
        self::assertNotNull($this->tenants->tenants->bySlug(TenantSlug::fromString('globex')));
    }

    public function testASlugIsCheckedAndTakenOnce(): void
    {
        $this->create('globex');

        try {
            $this->create('globex');
            self::fail('A slug is one tenant\'s.');
        } catch (AlreadyExists) {
        }
        foreach (['auth', 'management', 'xn--globex', 'Globex', 'ab'] as $slug) {
            try {
                $this->create($slug);
                self::fail($slug);
            } catch (InvalidValue) {
            }
        }
        self::assertSame(2, $this->tenants->read->page(PageRequest::of(1, 50))->total);
    }

    public function testATenantIsRenamedAndItsSlugKept(): void
    {
        $created = $this->create('globex');

        $renamed = ($this->tenants->rename)($created->tenant->id, 'Globex Corporation');
        ($this->tenants->rename)($created->tenant->id, 'Globex Corporation');

        self::assertSame('Globex Corporation', $renamed->tenant->name->value);
        self::assertSame('globex', $renamed->tenant->slug?->value);
        self::assertCount(1, $this->tenants->events->ofType(TenantRenamed::class), 'The same name changes nothing.');
        $this->expectException(NotFound::class);
        ($this->tenants->rename)(TenantId::fromString('5d3c0b8e-6a0f-4e2b-9a6d-1f0e2c3b4a59'), 'Nobody');
    }

    public function testDeletingATenantDeletesItsStoresAfterward(): void
    {
        $created = $this->create('globex');
        $store = $this->inTenant($created, function () {
            $model = AuthorizationModel::fromJson(self::MODEL);
            $store = $this->tenants->engine->createStore('clavia-globex');
            $this->tenants->apis->save(ResourceServer::register(
                ResourceServerId::fromString('rs_0123456789abcdef'),
                Audience::fromString('https://reports.globex.example'),
                'Reports API',
                [Permission::of('read:reports', 'Read reports')],
                $this->tenants->clock->now(),
            )->withAuthorization(AuthorizationSettings::of(
                true,
                $store,
                $this->tenants->engine->writeModel($store, $model),
                $model,
                [],
                false,
            )));

            return $store;
        });

        ($this->tenants->delete)($created->tenant->id);

        self::assertNull($this->tenants->tenants->find($created->tenant->id));
        self::assertCount(1, $this->tenants->events->ofType(TenantDeleted::class));
        self::assertFalse($this->tenants->engine->hasStore($store));
    }

    public function testAStoreTheEngineCannotDeleteLeavesTheTenantDeleted(): void
    {
        $created = $this->create('globex');
        $this->tenants->engine->goDown();

        ($this->tenants->delete)($created->tenant->id);

        self::assertNull($this->tenants->tenants->find($created->tenant->id));
    }

    public function testTheSystemTenantIsNeverDeleted(): void
    {
        $this->expectException(Conflict::class);

        ($this->tenants->delete)(TenantId::system());
    }

    public function testAnUnknownTenantIsNotFound(): void
    {
        $this->expectException(NotFound::class);

        ($this->tenants->delete)(TenantId::fromString('5d3c0b8e-6a0f-4e2b-9a6d-1f0e2c3b4a59'));
    }

    public function testAnotherTenantManagesNoTenant(): void
    {
        $created = $this->create('globex');
        $id = $created->tenant->id;
        $attempts = [
            fn (): mixed => $this->create('initech'),
            fn (): mixed => $this->tenants->read->page(PageRequest::of(1, 50)),
            fn (): mixed => $this->tenants->read->one($id),
            fn (): mixed => $this->tenants->read->bySlug('globex'),
            fn (): mixed => ($this->tenants->rename)($id, 'Mine'),
            fn (): mixed => ($this->tenants->delete)($id),
        ];

        foreach ($attempts as $index => $attempt) {
            try {
                $this->inTenant($created, $attempt);
                self::fail('Attempt ' . $index);
            } catch (SystemTenantRequired) {
            }
        }
        self::assertNotNull($this->tenants->tenants->find($id));
    }

    public function testTheDevelopmentTenantIsMadeOnceAndInDevelopmentOnly(): void
    {
        $seed = $this->tenants->seedTenant(true);

        self::assertInstanceOf(CreatedTenant::class, $seed('dev@clavia.test'));
        self::assertNull($seed('dev@clavia.test'), 'A rerun keeps it.');
        $this->expectException(LogicException::class);
        $this->tenants->seedTenant(false)('dev@clavia.test');
    }

    /** #510: with the dashboard's keys named, a tenant starts with the dashboard's client, on its own host. */
    public function testANewTenantGetsTheDashboardsClientOnItsOwnHost(): void
    {
        $this->held->release();
        $this->tenants = new TenantLifecycle(dashboardJwksUri: self::DASHBOARD_KEYS);
        $this->held = HeldScope::enter($this->tenants->scope, TenantIdentity::system());

        $created = $this->create('globex');

        $this->inTenant($created, function (): void {
            $client = $this->tenants->clients->find(ClientId::fromString(RegisterDashboardClient::CLIENT_ID));
            self::assertNotNull($client);
            self::assertSame(ClientAuthMethod::PrivateKeyJwt, $client->authMethod);
            self::assertSame(self::DASHBOARD_KEYS, $client->jwksUri?->uri->value);
            self::assertNull($client->secretHash(), 'Its key is its credential.');
            self::assertSame(
                ['https://management.globex.clavia.test/dashboard/auth/callback'],
                array_map(static fn (Url $uri): string => $uri->value, $client->redirectUris),
            );
            self::assertSame(
                'https://management.globex.clavia.test/dashboard/auth/backchannel-logout',
                $client->backChannelLogout?->uri->value,
            );
        });
        self::assertNull(
            $this->tenants->clients->find(ClientId::fromString(RegisterDashboardClient::CLIENT_ID)),
            "Nothing of it in the system tenant's.",
        );
    }

    public function testWithoutTheDashboardsKeysNoTenantGetsItsClient(): void
    {
        $created = $this->create('globex');

        $this->inTenant($created, function (): void {
            self::assertNull($this->tenants->clients->find(ClientId::fromString(RegisterDashboardClient::CLIENT_ID)));
        });
        $this->expectException(DashboardClientDeclined::class);
        (new RegisterDashboardClients($this->tenants->tenants, $this->tenants->scope, $this->tenants->dashboard))(true);
    }

    /** Running it again never lowers a policy an operator set on the client, and records only what it changes. */
    public function testRegisteringAgainKeepsWhatAnOperatorSetAndRecordsOnlyWhatChanged(): void
    {
        $this->held->release();
        $this->tenants = new TenantLifecycle(dashboardJwksUri: self::DASHBOARD_KEYS);
        $this->held = HeldScope::enter($this->tenants->scope, TenantIdentity::system());
        $created = $this->create('globex');
        $id = ClientId::fromString(RegisterDashboardClient::CLIENT_ID);

        $this->inTenant($created, function () use ($id): void {
            $client = $this->tenants->clients->find($id);
            self::assertNotNull($client);
            $this->tenants->clients->save(Client::register(
                $client->id,
                'Globex console',
                $client->type,
                $client->authMethod,
                null,
                $client->redirectUris,
                $client->grantTypes,
                $client->responseTypes,
                $client->createdAt,
                $client->postLogoutRedirectUris,
                $client->connections,
                $client->backChannelLogout,
                true,
                MfaPolicy::Required,
                true,
                true,
                initiateLoginUri: $client->initiateLoginUri,
                jwksUri: $client->jwksUri,
                organizationUsage: OrganizationUsage::Allow,
            ));
            $changes = count($this->tenants->events->ofType(ClientChanged::class));

            self::assertFalse(($this->tenants->dashboard)(), 'Found, not made.');

            $kept = $this->tenants->clients->find($id);
            self::assertNotNull($kept);
            self::assertSame(MfaPolicy::Required, $kept->mfaPolicy);
            self::assertTrue($kept->requiresDpop);
            self::assertTrue($kept->requiresPushedAuthorizationRequests);
            self::assertSame('Globex console', $kept->name);
            self::assertSame(OrganizationUsage::Allow, $kept->organizationUsage);
            $after = $this->tenants->events->ofType(ClientChanged::class);
            self::assertCount($changes, $after, 'Nothing of its shape moved.');
        });
    }

    /** The system tenant's client moves to the key only when asked: the second step of the upgrade (§10, q. 5). */
    public function testRegisteringLeavesTheSystemTenantsClientUnlessAsked(): void
    {
        $this->held->release();
        $this->tenants = new TenantLifecycle(dashboardJwksUri: self::DASHBOARD_KEYS);
        $this->held = HeldScope::enter($this->tenants->scope, TenantIdentity::system());
        $this->create('globex');
        $everyTenant = new RegisterDashboardClients(
            $this->tenants->tenants,
            $this->tenants->scope,
            $this->tenants->dashboard,
        );
        $id = ClientId::fromString(RegisterDashboardClient::CLIENT_ID);

        $served = $everyTenant(false);
        self::assertSame(['globex'], array_map(static fn (array $one): ?string => $one[0]->slug?->value, $served));
        self::assertFalse($served[0][1], 'Brought back to its shape: it existed.');
        self::assertNull($this->tenants->clients->find($id));

        $everyTenant(true);
        $system = $this->tenants->clients->find($id);
        self::assertNotNull($system);
        self::assertSame(
            ['https://management.clavia.test/dashboard/auth/callback'],
            array_map(static fn (Url $uri): string => $uri->value, $system->redirectUris),
        );
    }

    private function create(string $slug, ?string $administrator = null): CreatedTenant
    {
        return ($this->tenants->create)($slug, ucfirst($slug), $administrator, '192.0.2.1');
    }

    /**
     * @template T
     *
     * @param callable(): T $work
     *
     * @return T
     */
    private function inTenant(CreatedTenant $created, callable $work): mixed
    {
        return $this->tenants->scope->within($created->tenant->identity(), $work);
    }

    /**
     * @param list<Connection> $connections
     *
     * @return list<string>
     */
    private static function names(array $connections): array
    {
        $names = array_map(static fn (Connection $connection): string => $connection->name->value, $connections);
        sort($names);

        return $names;
    }
}
