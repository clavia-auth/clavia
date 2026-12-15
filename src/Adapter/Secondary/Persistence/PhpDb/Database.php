<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Persistence\PhpDb;

use Clavia\Application\Tenancy\NoTenantInScope;
use Clavia\Application\Tenancy\TenantScope;
use LogicException;
use PDO;
use PhpDb\Adapter\Adapter;
use PhpDb\Adapter\Driver\ResultInterface;
use PhpDb\Pgsql\AdapterPlatform;
use PhpDb\Pgsql\Pdo\Driver;
use RuntimeException;

/**
 * The one door to PostgreSQL: every repository and the migrator go through it.
 *
 * It wraps the `php-db/phpdb` adapter so that the rest of the persistence code states
 * SQL and parameters and gets plain rows back. The library is pre-1.0; if its API
 * moves, this class moves with it and the repositories do not.
 *
 * Queries are written out, with named parameters (`:client_id`). The statements this
 * server's guarantees rest on — `SELECT … FOR UPDATE`, `INSERT … RETURNING`,
 * `UPDATE … WHERE used_at IS NULL` — are exactly the ones a query builder hides or
 * cannot express, so they stay visible. The builder remains available through
 * {@see self::adapter()} for dynamic filters and pagination.
 *
 * The connection is opened on first use: building this object costs nothing, and a
 * request that needs no database never opens one.
 *
 * **Two kinds of connection** (docs/design/multi-tenancy.md §2, §4). The application's
 * ({@see self::application()}) connects as a role row-level security binds, and follows the tenant
 * scope: before a statement, when the scope's tenant is not the one the connection names, it sets
 * `clavia.tenant_id` (what `clavia_current_tenant()` reads, and every policy compares with), and to
 * nothing outside a scope, so that no policy matches. Its first statement also asks who it is, and
 * refuses ({@see RowSecurityBypassed}) a superuser, a `BYPASSRLS` role or one that owns a table (a
 * member of the owning role included): each skips the policies, and a policy nobody is bound by is
 * decoration. The owner's ({@see self::owner()}) runs the migrations, and nothing else.
 *
 * **A repository names its tenant too**, besides the policies: the second wall of §2, which holds
 * where a policy was dropped. A statement that says `:tenant` (`WHERE tenant_id = :tenant`) is given
 * the scope's tenant id, and outside a scope it fails before it is sent ({@see NoTenantInScope}). An
 * insert leaves `tenant_id` to its default, the connection's tenant, which the policy holds to the
 * scope's.
 */
final class Database
{
    private Adapter $adapter;

    /** The parameter a statement names its tenant by: {@see self::run()} gives it the scope's. */
    public const string TENANT = 'tenant';

    private const string TENANT_PARAMETER = '/:tenant\b/';

    /** The tenant the connection's `clavia.tenant_id` names ('' for none); null when it is not known. */
    private ?string $connectionTenant = null;

    private bool $roleChecked;

    private function __construct(PostgresUrl $url, private readonly ?TenantScope $scope)
    {
        $this->roleChecked = $scope === null;
        $connection = new PostgresConnection([
            'dsn' => $url->dsn,
            'username' => $url->username,
            'password' => $url->password,
            'driver_options' => [
                // Real server-side prepared statements: parameters never travel inside the SQL text.
                PDO::ATTR_EMULATE_PREPARES => false,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_STRINGIFY_FETCHES => false,
            ],
        ]);
        $driver = new Driver($connection);

        $this->adapter = new Adapter($driver, new AdapterPlatform($driver));
    }

    /**
     * The application's connection: as a role the policies bind, in the tenant the scope names.
     * Refuses, at its first statement, a role that would escape them.
     */
    public static function application(PostgresUrl $url, TenantScope $scope): self
    {
        return new self($url, $scope);
    }

    /**
     * The owner's connection, for the migrations (`CLAVIA_DATABASE_MIGRATION_URL`): it follows no
     * tenant, and the policies do not bind it. Never the application's.
     */
    public static function owner(PostgresUrl $url): self
    {
        return new self($url, null);
    }

    /**
     * Run a query and return every row.
     *
     * @param array<string, scalar|null> $parameters Named parameters, without the leading colon.
     *
     * @return list<array<string, mixed>>
     */
    public function fetchAll(string $sql, array $parameters = []): array
    {
        $rows = [];
        /** @var array<string, mixed> $row */
        foreach ($this->run($sql, $parameters) as $row) {
            $rows[] = $row;
        }

        return $rows;
    }

    /**
     * Run a query expected to match at most one row.
     *
     * @param array<string, scalar|null> $parameters
     *
     * @return array<string, mixed>|null The row, or null when there is none.
     */
    public function fetchOne(string $sql, array $parameters = []): ?array
    {
        return $this->fetchAll($sql, $parameters)[0] ?? null;
    }

    /**
     * Run a query and return the first column of its first row, or null when there is no row.
     *
     * @param array<string, scalar|null> $parameters
     */
    public function fetchValue(string $sql, array $parameters = []): mixed
    {
        $row = $this->fetchOne($sql, $parameters);

        return $row === null ? null : array_first($row);
    }

    /**
     * Run a statement that changes rows.
     *
     * @param array<string, scalar|null> $parameters
     *
     * @return int How many rows it affected — the answer to "did I win?" for a conditional
     *             `UPDATE … WHERE used_at IS NULL`.
     */
    public function execute(string $sql, array $parameters = []): int
    {
        return $this->run($sql, $parameters)->getAffectedRows();
    }

    /**
     * Run several statements at once, with no parameters: a migration file.
     *
     * Never give this anything built from input.
     */
    public function executeScript(string $sql): void
    {
        $this->followTheScope();
        $this->pdo()->exec($sql);
    }

    public function beginTransaction(): void
    {
        $this->pdo()->beginTransaction();
    }

    public function commit(): void
    {
        $this->pdo()->commit();
    }

    public function rollBack(): void
    {
        $this->pdo()->rollBack();
        // A setting changed in a transaction that is rolled back is undone with it (PostgreSQL, SET).
        $this->connectionTenant = null;
    }

    public function inTransaction(): bool
    {
        $connection = $this->adapter->getDriver()->getConnection();

        return $connection->isConnected() && $this->pdo()->inTransaction();
    }

    /**
     * The underlying adapter, for the SQL builder (`PhpDb\Sql\Sql`). The connection is set to the
     * scope's tenant first: what is built with it runs in the scope it was built in.
     */
    public function adapter(): Adapter
    {
        $this->followTheScope();

        return $this->adapter;
    }

    /**
     * @param array<string, scalar|null> $parameters
     */
    private function run(string $sql, array $parameters): ResultInterface
    {
        $this->followTheScope();
        if (preg_match(self::TENANT_PARAMETER, $sql) === 1 && ! array_key_exists(self::TENANT, $parameters)) {
            $parameters[self::TENANT] = $this->tenant();
        }

        return $this->statement($sql, $parameters);
    }

    /**
     * The scope's tenant, for a statement's `:tenant`.
     *
     * @throws NoTenantInScope Outside a scope.
     * @throws LogicException  On the owner's connection, which works for no tenant.
     */
    private function tenant(): string
    {
        if ($this->scope === null) {
            throw new LogicException('The owner\'s connection works for no tenant: it has no :tenant to give.');
        }

        return $this->scope->current()->id->value;
    }

    /**
     * Before a statement of the application's connection: the role checked once, and the connection
     * set to the scope's tenant when it names another (or one when the scope names none).
     *
     * @throws RowSecurityBypassed
     */
    private function followTheScope(): void
    {
        if ($this->scope === null) {
            return;
        }
        $entered = $this->scope->entered();
        $tenant = $entered === null ? '' : $entered->id->value;

        if (! $this->roleChecked) {
            /** @var array{rolsuper: bool, rolbypassrls: bool, owns: bool}|false $role */
            $role = $this->statement(
                'SELECT r.rolsuper, r.rolbypassrls, '
                // Any table of the database, whatever the role may see of its schema.
                . "EXISTS (SELECT 1 FROM pg_tables t WHERE t.schemaname NOT IN ('pg_catalog', 'information_schema') "
                . "AND pg_has_role(current_user, t.tableowner, 'USAGE')) AS owns, "
                . "set_config('clavia.tenant_id', :tenant, false) AS tenant "
                . 'FROM pg_roles r WHERE r.rolname = current_user',
                ['tenant' => $tenant],
            )->current();
            if (! is_array($role)) {
                throw new RowSecurityBypassed('The connection\'s role could not be read.');
            }
            $escape = match (true) {
                $role['rolsuper'] => 'is a superuser',
                $role['rolbypassrls'] => 'has BYPASSRLS',
                $role['owns'] => 'owns tables',
                default => null,
            };
            if ($escape !== null) {
                throw new RowSecurityBypassed(sprintf(
                    'The application\'s database role %s, so row-level security would not bind it. '
                    . 'Connect as a role of its own (CLAVIA_DATABASE_URL, docs/PRODUCTION.md).',
                    $escape,
                ));
            }
            $this->roleChecked = true;
            $this->connectionTenant = $tenant;

            return;
        }

        if ($tenant !== $this->connectionTenant) {
            $this->statement("SELECT set_config('clavia.tenant_id', :tenant, false)", ['tenant' => $tenant]);
            $this->connectionTenant = $tenant;
        }
    }

    /**
     * @param array<string, scalar|null> $parameters
     */
    private function statement(string $sql, array $parameters): ResultInterface
    {
        $result = $this->adapter->createStatement($sql)->execute($parameters);
        if ($result === null) {
            throw new RuntimeException('The database driver returned no result.');
        }

        return $result;
    }

    /**
     * Transactions and scripts go straight to PDO: the library keeps its own nesting
     * counter, and this server's transaction semantics are {@see PhpDbTransactionManager}'s.
     */
    private function pdo(): PDO
    {
        $pdo = $this->adapter->getDriver()->getConnection()->connect()->getResource();
        if (! $pdo instanceof PDO) {
            throw new RuntimeException('The database connection is not a PDO connection.');
        }

        return $pdo;
    }
}
