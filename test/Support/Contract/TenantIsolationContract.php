<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Domain\Branding\BrandName;
use Clavia\Domain\Branding\Logo;
use Clavia\Domain\Branding\Branding;
use Clavia\Domain\Branding\OrganizationBrandingRepository;
use Clavia\Domain\Branding\TenantBrandingRepository;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\ClientType;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\Client\ResponseType;
use Clavia\Domain\Connection\Connection;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Connection\ConnectionRepository;
use Clavia\Domain\Identity\User;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationMetadata;
use Clavia\Domain\Organization\OrganizationName;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Rbac\GrantedPermission;
use Clavia\Domain\Rbac\Role;
use Clavia\Domain\Rbac\RoleId;
use Clavia\Domain\Rbac\RoleRepository;
use Clavia\Domain\ResourceServer\Permission;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\PageRequest;
use Clavia\Domain\Shared\Scope;
use Clavia\Domain\Shared\Url;
use Clavia\Domain\Tenancy\TenantIdentity;
use DateTimeImmutable;
use ClaviaTest\Support\TestImages;
use PHPUnit\Framework\Attributes\Test;

/**
 * docs/design/multi-tenancy.md §7 rules 3 to 5, §8: what tenant A wrote, tenant B neither reads, counts,
 * changes, deletes nor collides with, the same address, client id, API identifier and role name
 * included. Run by the PostgreSQL adapters, under row-level security and their own filters, and by
 * their doubles, apart per tenant.
 */
trait TenantIsolationContract
{
    /** The scope the repositories under test follow. */
    abstract protected function isolationScope(): TenantScope;

    /** A tenant, made where the storage needs one to exist. */
    abstract protected function aTenant(string $slug): TenantIdentity;

    abstract protected function users(): UserRepository;

    abstract protected function connections(): ConnectionRepository;

    abstract protected function clients(): ClientRepository;

    abstract protected function roles(): RoleRepository;

    abstract protected function resourceServers(): ResourceServerRepository;

    abstract protected function organizations(): OrganizationRepository;

    abstract protected function tenantBranding(): TenantBrandingRepository;

    abstract protected function organizationBranding(): OrganizationBrandingRepository;

    #[Test]
    public function anOrganisationsLookIsItsTenantsAlone(): void
    {
        $acme = $this->aTenant('acme');
        $globex = $this->aTenant('globex');
        $id = OrganizationId::fromString('org_WAYNEAAAAAAAAAAA');
        $this->in($acme, function () use ($id): void {
            $this->organizations()->save(self::isolatedOrganization($id, 'Wayne Enterprises'));
            $this->transactional(function () use ($id): void {
                $this->organizationBranding()->lockForChange($id);
                $this->organizationBranding()->saveLogo($id, Logo::fromBytes(TestImages::png()));
            });
        });

        $this->in($globex, function () use ($id): void {
            $this->organizations()->save(self::isolatedOrganization($id, 'Wayne of Globex'));
            self::assertNull($this->organizationBranding()->find($id)->logoVersion);
            self::assertNull($this->organizationBranding()->logo($id));
            self::assertFalse($this->organizationBranding()->deleteLogo($id));
        });

        $this->in($acme, function () use ($id): void {
            self::assertNotNull($this->organizationBranding()->logo($id));
        });
    }

    #[Test]
    public function aTenantsLookIsItsOwn(): void
    {
        $acme = $this->aTenant('acme');
        $globex = $this->aTenant('globex');
        $this->in($acme, function (): void {
            $this->tenantBranding()->save(Branding::none()->withName(BrandName::fromString('Acme')));
            $this->tenantBranding()->saveLogo(Logo::fromBytes(TestImages::png()));
        });

        $this->in($globex, function (): void {
            self::assertNull($this->tenantBranding()->find()->name);
            self::assertNull($this->tenantBranding()->find()->logoVersion);
            self::assertNull($this->tenantBranding()->logo());
            self::assertFalse($this->tenantBranding()->deleteLogo());
            $this->tenantBranding()->save(Branding::none()->withName(BrandName::fromString('Globex')));
        });

        $this->in($acme, function (): void {
            self::assertSame('Acme', $this->tenantBranding()->find()->name?->value);
            self::assertNotNull($this->tenantBranding()->logo());
        });
    }

    #[Test]
    public function anOrganizationAndItsMembersAreTheirTenantsAlone(): void
    {
        $acme = $this->aTenant('acme');
        $globex = $this->aTenant('globex');
        $id = OrganizationId::fromString('org_WAYNEAAAAAAAAAAA');
        $name = OrganizationName::fromString('wayne');
        $person = UserId::fromString('6a7f3c1e-2b4d-4e5f-8a9b-0c1d2e3f4a5c');
        $joined = new DateTimeImmutable('2026-02-02T10:00:00Z');
        $this->in($acme, function () use ($id, $person, $joined): void {
            $this->connections()->add(self::isolatedPool());
            $this->users()->save(self::isolatedUser($person, 'bruce@wayne.example'));
            $this->organizations()->save(self::isolatedOrganization($id, 'Wayne Enterprises'));
            $this->organizations()->addMember($id, $person, $joined);
        });

        $this->in($globex, function () use ($id, $name, $person, $joined): void {
            $this->connections()->add(self::isolatedPool());
            self::assertNull($this->organizations()->find($id));
            self::assertNull($this->organizations()->findByName($name));
            self::assertSame(0, $this->organizations()->page(PageRequest::of(1, 10))->total);
            self::assertSame(0, $this->organizations()->members($id, PageRequest::of())->total);
            self::assertFalse($this->organizations()->removeMember($id, $person));
            $this->organizations()->delete($id);

            // The same id and name are another organisation here, and the same person id another account.
            $this->users()->save(self::isolatedUser($person, 'lucius@globex.example'));
            $this->organizations()->save(self::isolatedOrganization($id, 'Wayne of Globex'));
            self::assertFalse($this->organizations()->isMember($id, $person));
            self::assertTrue($this->organizations()->addMember($id, $person, $joined));
        });

        $this->in($acme, function () use ($id, $person): void {
            $kept = $this->organizations()->find($id);
            self::assertSame('Wayne Enterprises', $kept?->displayName, 'Neither deleted nor changed.');
            self::assertSame(1, $this->organizations()->members($id, PageRequest::of())->total);
            self::assertTrue($this->organizations()->isMember($id, $person));
        });
    }

    #[Test]
    public function anAccountIsItsTenantsAlone(): void
    {
        $acme = $this->aTenant('acme');
        $globex = $this->aTenant('globex');
        $id = UserId::fromString('6a7f3c1e-2b4d-4e5f-8a9b-0c1d2e3f4a5b');
        $password = ConnectionName::fromString('password');
        $this->in($acme, function () use ($id): void {
            $this->connections()->add(self::isolatedPool());
            $this->users()->save(self::isolatedUser($id, 'ada@acme.example'));
        });

        $this->in($globex, function () use ($id, $password): void {
            $this->connections()->add(self::isolatedPool());
            self::assertNull($this->users()->find($id));
            self::assertNull($this->users()->findByEmail($password, 'ada@acme.example'));
            self::assertSame([], $this->users()->matchingEmail('ada@acme.example', [$password]));
            self::assertSame(0, $this->users()->countIn($password));
            self::assertSame(0, $this->users()->page(PageRequest::of(1, 10))->total);
            $this->users()->delete($id);

            // The same address, and even the same id, is another account here: nothing collides.
            $this->users()->save(self::isolatedUser($id, 'ada@acme.example'));
            $another = UserId::fromString('7b8f3c1e-2b4d-4e5f-8a9b-0c1d2e3f4a5b');
            $this->users()->save(self::isolatedUser($another, 'x@y.z'));
            self::assertSame(2, $this->users()->countIn($password));
        });

        $this->in($acme, function () use ($id, $password): void {
            self::assertSame('ada@acme.example', $this->users()->find($id)?->email, 'Neither deleted nor changed.');
            self::assertSame(1, $this->users()->countIn($password));
            self::assertCount(1, $this->connections()->all());
        });
    }

    #[Test]
    public function aClientIdIsItsTenantsAlone(): void
    {
        $acme = $this->aTenant('acme');
        $globex = $this->aTenant('globex');
        $id = ClientId::fromString('reports-app');
        $this->in($acme, fn () => $this->clients()->save(self::isolatedClient($id, 'Acme Reports')));

        $this->in($globex, function () use ($id): void {
            self::assertNull($this->clients()->find($id));
            self::assertNull($this->clients()->findByName('Acme Reports'));
            self::assertFalse($this->clients()->registersRedirectOrigin('https://reports.example'));
            self::assertSame(0, $this->clients()->page(PageRequest::of(1, 10))->total);
            $this->clients()->delete($id);
            $this->clients()->save(self::isolatedClient($id, 'Globex Reports'));
            self::assertSame('Globex Reports', $this->clients()->find($id)?->name);
        });

        $this->in($acme, function () use ($id): void {
            self::assertSame('Acme Reports', $this->clients()->find($id)?->name, 'Neither deleted nor changed.');
            self::assertSame(1, $this->clients()->page(PageRequest::of(1, 10))->total);
        });
    }

    #[Test]
    public function anApiAndARoleAreTheirTenantsAlone(): void
    {
        $acme = $this->aTenant('acme');
        $globex = $this->aTenant('globex');
        $identifier = Audience::fromString('https://reports.example/api/');
        $api = self::isolatedApi('rs_reportsAAAAAAAAA', $identifier);
        $role = RoleId::fromString('rol_ANALYSTAAAAAAAAA');
        $this->in($acme, function () use ($api, $role): void {
            $this->resourceServers()->save($api);
            $this->roles()->save(self::isolatedRole($role, $api));
        });

        $this->in($globex, function () use ($api, $identifier, $role): void {
            self::assertNull($this->resourceServers()->find($api->id));
            self::assertNull($this->resourceServers()->findByIdentifier($identifier));
            self::assertNull($this->roles()->find($role));
            self::assertNull($this->roles()->findByName('Analyst'));
            self::assertSame([], $this->roles()->all());
            $this->roles()->delete($role);
            $this->resourceServers()->delete($api->id);

            // The same identifier and the same role name are this tenant's to take too.
            $other = self::isolatedApi('rs_reportsBBBBBBBBB', $identifier);
            $this->resourceServers()->save($other);
            $this->roles()->save(self::isolatedRole(RoleId::fromString('rol_ANALYSTBBBBBBBBB'), $other));
            self::assertTrue($this->resourceServers()->findByIdentifier($identifier)?->id->equals($other->id));
        });

        $this->in($acme, function () use ($api, $identifier, $role): void {
            self::assertTrue($this->resourceServers()->findByIdentifier($identifier)?->id->equals($api->id));
            self::assertSame('Analyst', $this->roles()->find($role)?->name, 'Neither deleted nor changed.');
            self::assertCount(1, $this->roles()->all());
        });
    }

    /**
     * @template T
     *
     * @param callable(): T $work
     *
     * @return T
     */
    private function in(TenantIdentity $tenant, callable $work): mixed
    {
        return $this->isolationScope()->within($tenant, $work);
    }

    private static function isolatedPool(): Connection
    {
        return Connection::pool(
            ConnectionName::fromString('password'),
            'Username-Password',
            true,
            true,
            new DateTimeImmutable('2026-01-15T10:00:00Z'),
        );
    }

    private static function isolatedOrganization(OrganizationId $id, string $displayName): Organization
    {
        return Organization::define(
            $id,
            OrganizationName::fromString('wayne'),
            $displayName,
            OrganizationMetadata::empty(),
            new DateTimeImmutable('2026-02-01T10:00:00Z'),
        );
    }

    private static function isolatedUser(UserId $id, string $email): User
    {
        return User::register($id, $email, null, new DateTimeImmutable('2026-01-15T10:00:00Z'));
    }

    private static function isolatedClient(ClientId $id, string $name): Client
    {
        return Client::register(
            $id,
            $name,
            ClientType::Public,
            ClientAuthMethod::None,
            null,
            [Url::fromString('https://reports.example/callback')],
            [GrantType::AuthorizationCode],
            [ResponseType::Code],
            new DateTimeImmutable('2026-01-15T10:00:00Z'),
        );
    }

    private static function isolatedApi(string $id, Audience $identifier): ResourceServer
    {
        return ResourceServer::register(
            ResourceServerId::fromString($id),
            $identifier,
            'Reports API',
            [Permission::of('reports:read')],
            new DateTimeImmutable('2026-01-15T10:00:00Z'),
        );
    }

    private static function isolatedRole(RoleId $id, ResourceServer $api): Role
    {
        return Role::define(
            $id,
            'Analyst',
            'Reads reports',
            [new GrantedPermission($api->id, Scope::fromString('reports:read'))],
            new DateTimeImmutable('2026-01-15T10:00:00Z'),
        );
    }
}
