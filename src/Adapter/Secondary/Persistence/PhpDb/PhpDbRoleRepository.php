<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Persistence\PhpDb;

use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Rbac\GrantedPermission;
use Clavia\Domain\Rbac\HolderCounts;
use Clavia\Domain\Rbac\Role;
use Clavia\Domain\Rbac\RoleId;
use Clavia\Domain\Rbac\RoleRepository;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;
use Clavia\Domain\Shared\Scope;
use Clavia\Domain\Shared\ScopeSet;
use DateTimeImmutable;
use LogicException;
use Throwable;

/**
 * Roles in `roles`, what they grant in `role_permissions`, who holds them in
 * `user_roles`.
 *
 * Writes that touch several rows run in a transaction of their own (or of the caller's),
 * so a role is never seen with half its permissions, nor a person with half their roles.
 *
 * @psalm-type RoleRow = array{id: string, name: string, description: string, created_at: string,
 *                             provisionable: bool}
 */
final readonly class PhpDbRoleRepository implements RoleRepository
{
    private const string COLUMNS = 'id, name, description, created_at, provisionable';

    /**
     * The roles a person (`:user_id`) holds: tenant-wide, and within the organisation `:organization_id` names, when it
     * names one (docs/design/multi-tenancy-organisations.md §2). One subquery both reads are built from, so what a
     * token gets and what an operator is shown never part ways.
     */
    private const string HELD = <<<'SQL'
        SELECT role_id FROM user_roles WHERE tenant_id = :tenant AND user_id = :user_id
        UNION
        SELECT role_id FROM organization_member_roles
        WHERE tenant_id = :tenant AND user_id = :user_id AND organization_id = :organization_id
        SQL;

    public function __construct(
        private Database $database,
        private TransactionManager $transactions,
    ) {
    }

    #[\Override]
    public function find(RoleId $id): ?Role
    {
        return $this->one('id = :key', $id->value);
    }

    #[\Override]
    public function lockForChange(RoleId $id): ?Role
    {
        // Outside a transaction the lock would end with the statement, and the change it guards would be saved over
        // whatever another request wrote in between.
        if (! $this->database->inTransaction()) {
            throw new LogicException('A role can only be locked inside a transaction.');
        }

        return $this->one('id = :key FOR UPDATE', $id->value);
    }

    #[\Override]
    public function findByName(string $name): ?Role
    {
        return $this->one('name = :key', $name);
    }

    #[\Override]
    public function save(Role $role): void
    {
        try {
            $this->transactions->transactional(fn () => $this->write($role));
        } catch (Throwable $failure) {
            throw Constraint::isUniqueViolation($failure, 'uq_roles_name')
                ? new AlreadyExists('A role with this name already exists.', 0, $failure)
                : $failure;
        }
    }

    #[\Override]
    public function delete(RoleId $id): void
    {
        $this->database->execute(
            'DELETE FROM roles WHERE tenant_id = :tenant AND id = :id',
            ['id' => $id->value],
        );
    }

    #[\Override]
    public function page(PageRequest $request, ?array $ids = null, ?ResourceServerId $resourceServer = null): Page
    {
        $search = Search::across($request, ['name', 'description']);
        if ($ids !== null) {
            $search = $search->among('id', array_map(static fn (RoleId $id): string => $id->value, $ids));
        }
        if ($resourceServer !== null) {
            // `ix_role_permissions_permission` leads with the API. A permission the API stops defining leaves
            // every role (a cascade), so a role found here grants something the API still defines.
            $search = $search->narrowedBy(
                'id IN (SELECT role_id FROM role_permissions'
                . ' WHERE tenant_id = :tenant AND resource_server_id = :resource_server_id)',
                ['resource_server_id' => $resourceServer->value],
            );
        }
        /** @var int|string $total */
        $total = $this->database->fetchValue('SELECT count(*) FROM roles ' . $search->where, $search->parameters);
        /** @var list<RoleRow> $rows */
        $rows = $this->database->fetchAll(
            'SELECT ' . self::COLUMNS . ' FROM roles ' . $search->where
            . ' ORDER BY created_at DESC, id LIMIT :limit OFFSET :offset',
            $search->pageParameters($request),
        );

        return new Page(array_map($this->hydrate(...), $rows), max(0, (int) $total), $request);
    }

    #[\Override]
    public function all(): array
    {
        /** @var list<RoleRow> $rows */
        $rows = $this->database->fetchAll(
            'SELECT ' . self::COLUMNS . ' FROM roles WHERE tenant_id = :tenant ORDER BY name',
        );

        return array_map($this->hydrate(...), $rows);
    }

    #[\Override]
    public function assign(RoleId $role, UserId $user, DateTimeImmutable $at): void
    {
        $this->database->execute(
            <<<'SQL'
                INSERT INTO user_roles (user_id, role_id, assigned_at, by_hand)
                VALUES (:user_id, :role_id, :assigned_at, true)
                ON CONFLICT (tenant_id, user_id, role_id) DO UPDATE SET by_hand = true
                SQL,
            ['user_id' => $user->value, 'role_id' => $role->value, 'assigned_at' => Timestamp::toDatabase($at)],
        );
    }

    #[\Override]
    public function grantThroughGroup(RoleId $role, UserId $user, DateTimeImmutable $at): bool
    {
        return $this->database->execute(
            <<<'SQL'
                INSERT INTO user_roles (user_id, role_id, assigned_at, by_hand)
                VALUES (:user_id, :role_id, :assigned_at, false)
                ON CONFLICT (tenant_id, user_id, role_id) DO NOTHING
                SQL,
            ['user_id' => $user->value, 'role_id' => $role->value, 'assigned_at' => Timestamp::toDatabase($at)],
        ) === 1;
    }

    #[\Override]
    public function withdrawGroupGrant(RoleId $role, UserId $user): bool
    {
        return $this->database->execute(
            'DELETE FROM user_roles WHERE tenant_id = :tenant AND user_id = :user_id AND role_id = :role_id'
            . ' AND NOT by_hand',
            ['user_id' => $user->value, 'role_id' => $role->value],
        ) === 1;
    }

    #[\Override]
    public function rolesThroughGroups(UserId $user): array
    {
        /** @var list<string> $ids */
        $ids = array_column($this->database->fetchAll(
            'SELECT role_id FROM user_roles WHERE tenant_id = :tenant AND user_id = :user_id AND NOT by_hand'
            . ' ORDER BY role_id',
            ['user_id' => $user->value],
        ), 'role_id');

        return array_map(RoleId::fromString(...), $ids);
    }

    #[\Override]
    public function unassign(RoleId $role, UserId $user): void
    {
        $this->database->execute(
            'DELETE FROM user_roles WHERE tenant_id = :tenant AND user_id = :user_id AND role_id = :role_id',
            ['user_id' => $user->value, 'role_id' => $role->value],
        );
    }

    #[\Override]
    public function replaceRolesOf(UserId $user, array $roles, DateTimeImmutable $at): void
    {
        $wanted = array_map(static fn (RoleId $role): string => $role->value, $roles);

        $this->transactions->transactional(function () use ($user, $roles, $wanted, $at): void {
            /** @var list<string> $held */
            $held = array_column($this->database->fetchAll(
                'SELECT role_id FROM user_roles WHERE tenant_id = :tenant AND user_id = :user_id FOR UPDATE',
                ['user_id' => $user->value],
            ), 'role_id');
            foreach (array_diff($held, $wanted) as $dropped) {
                $this->unassign(RoleId::fromString($dropped), $user);
            }
            foreach ($roles as $role) {
                $this->assign($role, $user, $at);
            }
        });
    }

    #[\Override]
    public function rolesOf(UserId $user, ?OrganizationId $in = null): array
    {
        /** @var list<RoleRow> $rows */
        $rows = $this->database->fetchAll(
            'SELECT ' . self::COLUMNS . ' FROM roles WHERE tenant_id = :tenant AND id IN ('
            . self::HELD . ') ORDER BY name',
            ['user_id' => $user->value, 'organization_id' => $in?->value],
        );

        return array_map($this->hydrate(...), $rows);
    }

    #[\Override]
    public function assignIn(OrganizationId $organization, RoleId $role, UserId $user, DateTimeImmutable $at): bool
    {
        return $this->database->execute(
            <<<'SQL'
                INSERT INTO organization_member_roles (organization_id, user_id, role_id, assigned_at)
                VALUES (:organization_id, :user_id, :role_id, :assigned_at)
                ON CONFLICT (tenant_id, organization_id, user_id, role_id) DO NOTHING
                SQL,
            [
                'organization_id' => $organization->value,
                'user_id' => $user->value,
                'role_id' => $role->value,
                'assigned_at' => Timestamp::toDatabase($at),
            ],
        ) === 1;
    }

    #[\Override]
    public function unassignIn(OrganizationId $organization, RoleId $role, UserId $user): bool
    {
        return $this->database->execute(
            <<<'SQL'
                DELETE FROM organization_member_roles
                WHERE tenant_id = :tenant AND organization_id = :organization_id AND user_id = :user_id
                    AND role_id = :role_id
                SQL,
            ['organization_id' => $organization->value, 'user_id' => $user->value, 'role_id' => $role->value],
        ) === 1;
    }

    #[\Override]
    public function rolesIn(OrganizationId $organization, UserId $user): array
    {
        /** @var list<RoleRow> $rows */
        $rows = $this->database->fetchAll(
            <<<'SQL'
                SELECT roles.id, roles.name, roles.description, roles.created_at, roles.provisionable
                FROM roles
                JOIN organization_member_roles AS given
                    ON given.tenant_id = roles.tenant_id AND given.role_id = roles.id
                WHERE roles.tenant_id = :tenant AND given.organization_id = :organization_id
                    AND given.user_id = :user_id
                ORDER BY roles.name
                SQL,
            ['organization_id' => $organization->value, 'user_id' => $user->value],
        );

        return array_map($this->hydrate(...), $rows);
    }

    #[\Override]
    public function holders(RoleId $role, PageRequest $request): Page
    {
        /** @var int|string $total */
        $total = $this->database->fetchValue(
            'SELECT count(*) FROM user_roles WHERE tenant_id = :tenant AND role_id = :role_id',
            ['role_id' => $role->value],
        );
        /** @var list<string> $ids */
        $ids = array_column($this->database->fetchAll(
            <<<'SQL'
                SELECT user_id FROM user_roles WHERE tenant_id = :tenant AND role_id = :role_id
                ORDER BY assigned_at DESC, user_id LIMIT :limit OFFSET :offset
                SQL,
            ['role_id' => $role->value, 'limit' => $request->perPage, 'offset' => $request->offset()],
        ), 'user_id');

        return new Page(
            array_map(static fn (string $id): UserId => UserId::fromString($id), $ids),
            max(0, (int) $total),
            $request,
        );
    }

    #[\Override]
    public function holderCounts(array $roles): HolderCounts
    {
        if ($roles === []) {
            return new HolderCounts([]);
        }

        // One grouped count for the page, answered by `ix_user_roles_role`, which leads with the role.
        /** @var list<array{role_id: string, holders: int}> $rows */
        $rows = $this->database->fetchAll(
            <<<'SQL'
                SELECT role_id, count(*) AS holders FROM user_roles
                WHERE tenant_id = :tenant AND role_id IN (SELECT jsonb_array_elements_text(CAST(:roles AS jsonb)))
                GROUP BY role_id
                SQL,
            ['roles' => Jsonb::encode(array_map(static fn (RoleId $role): string => $role->value, $roles))],
        );

        $counts = [];
        foreach ($rows as $row) {
            $counts[$row['role_id']] = max(0, $row['holders']);
        }

        return new HolderCounts($counts);
    }

    #[\Override]
    public function permissionsHeld(
        UserId $user,
        ResourceServerId $resourceServer,
        ?OrganizationId $in = null,
    ): ScopeSet {
        /** @var list<string> $values */
        $values = array_column($this->database->fetchAll(
            'SELECT DISTINCT value FROM role_permissions WHERE tenant_id = :tenant'
            . ' AND resource_server_id = :resource_server_id AND role_id IN (' . self::HELD . ')',
            [
                'user_id' => $user->value,
                'resource_server_id' => $resourceServer->value,
                'organization_id' => $in?->value,
            ],
        ), 'value');

        return ScopeSet::of(...array_map(static fn (string $value): Scope => Scope::fromString($value), $values));
    }

    private function write(Role $role): void
    {
        $this->database->execute(
            <<<'SQL'
                INSERT INTO roles (id, name, description, created_at, provisionable)
                VALUES (:id, :name, :description, :created_at, :provisionable)
                ON CONFLICT (tenant_id, id) DO UPDATE SET
                    name = EXCLUDED.name,
                    description = EXCLUDED.description,
                    provisionable = EXCLUDED.provisionable
                SQL,
            [
                'id' => $role->id->value,
                'name' => $role->name,
                'description' => $role->description,
                'created_at' => Timestamp::toDatabase($role->createdAt),
                'provisionable' => $role->provisionable,
            ],
        );

        // Nothing points at a role's grants, so replacing them whole is safe.
        $this->database->execute(
            'DELETE FROM role_permissions WHERE tenant_id = :tenant AND role_id = :id',
            ['id' => $role->id->value],
        );
        foreach ($role->permissions as $permission) {
            $this->database->execute(
                <<<'SQL'
                    INSERT INTO role_permissions (role_id, resource_server_id, value)
                    VALUES (:role_id, :resource_server_id, :value)
                    SQL,
                [
                    'role_id' => $role->id->value,
                    'resource_server_id' => $permission->resourceServerId->value,
                    'value' => $permission->value->value,
                ],
            );
        }
    }

    private function one(string $condition, string $key): ?Role
    {
        /** @var RoleRow|null $row */
        $row = $this->database->fetchOne(
            'SELECT ' . self::COLUMNS . ' FROM roles WHERE tenant_id = :tenant AND ' . $condition,
            ['key' => $key],
        );

        return $row === null ? null : $this->hydrate($row);
    }

    /**
     * @param RoleRow $row
     */
    private function hydrate(array $row): Role
    {
        /** @var list<array{resource_server_id: string, value: string, is_system: bool}> $permissions */
        $permissions = $this->database->fetchAll(
            <<<'SQL'
                SELECT role_permissions.resource_server_id, role_permissions.value, resource_servers.is_system
                FROM role_permissions
                JOIN resource_servers
                    ON resource_servers.tenant_id = role_permissions.tenant_id
                    AND resource_servers.id = role_permissions.resource_server_id
                WHERE role_permissions.tenant_id = :tenant AND role_permissions.role_id = :id
                SQL,
            ['id' => $row['id']],
        );

        return Role::define(
            RoleId::fromString($row['id']),
            $row['name'],
            $row['description'],
            array_map(
                static fn (array $permission): GrantedPermission => new GrantedPermission(
                    ResourceServerId::fromString($permission['resource_server_id']),
                    Scope::fromString($permission['value']),
                    $permission['is_system'],
                ),
                $permissions,
            ),
            Timestamp::fromDatabase($row['created_at']),
            $row['provisionable'],
        );
    }
}
