<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Integration\Persistence;

use ClaviaTest\Support\IntegrationTestCase;
use ClaviaTest\Support\TestStorage;

/**
 * docs/design/multi-tenancy.md §8, *Architecture*: every table a tenant owns has `tenant_id NOT NULL`,
 * row-level security on, and its one policy; every unique index and every foreign key leads with
 * `tenant_id`, so that no constraint answers across tenants and no row references another tenant's.
 *
 * A new table is a tenant's unless it is listed in {@see self::INSTANCE_TABLES}, so it keeps every
 * rule from its first migration.
 */
final class TenantIsolationSchemaTest extends IntegrationTestCase
{
    /**
     * Not a tenant's: the tenants themselves, the migration history, and the keys tenants keep at the providers,
     * which the system tenant's scope alone writes (docs/design/multi-tenancy-organisations.md §2).
     */
    private const array INSTANCE_TABLES = ['schema_migrations', 'tenant_key_references', 'tenants'];

    /**
     * The unique indexes that answer across tenants on purpose: a custom domain serves one tenant of the
     * instance (docs/design/multi-tenancy-organisations.md §2, *Custom domains*), which DNS publishes anyway.
     */
    private const array INSTANCE_WIDE_INDEXES = ['uq_tenant_domains_serving'];

    public function testEveryTenantTableIsIsolated(): void
    {
        $tables = $this->tables();
        self::assertNotSame([], $tables);
        foreach ($tables as $table) {
            self::assertSame([], $this->rulesBroken($table), $table . ' is a tenant\'s table.');
        }
    }

    public function testTheTenantsTableIsBehindItsPolicies(): void
    {
        self::assertTrue(TestStorage::owner()->fetchValue(
            "SELECT relrowsecurity FROM pg_class WHERE oid = 'public.tenants'::regclass",
        ));
        self::assertSame(4, TestStorage::owner()->fetchValue(
            "SELECT count(*) FROM pg_policies WHERE schemaname = 'public' AND tablename = 'tenants'",
        ));
    }

    /** A tenant reads its own keys at the providers; the system tenant's scope reads every tenant's, and writes. */
    public function testTheKeyReferencesAreBehindTheirPolicies(): void
    {
        self::assertTrue(TestStorage::owner()->fetchValue(
            "SELECT relrowsecurity FROM pg_class WHERE oid = 'public.tenant_key_references'::regclass",
        ));
        self::assertSame(
            [
                ['policyname' => 'tenant_key_references_read', 'cmd' => 'SELECT'],
                ['policyname' => 'tenant_key_references_write', 'cmd' => 'ALL'],
            ],
            TestStorage::owner()->fetchAll(
                'SELECT policyname, cmd FROM pg_policies WHERE schemaname = \'public\' '
                . 'AND tablename = \'tenant_key_references\' ORDER BY policyname',
            ),
        );
    }

    /** @return list<string> */
    private function tables(): array
    {
        /** @var list<string> */
        return array_column(TestStorage::owner()->fetchAll(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename",
        ), 'tablename') |> (static fn (array $all): array => array_values(array_diff($all, self::INSTANCE_TABLES)));
    }

    /** @return list<string> What the table lacks, in words. */
    private function rulesBroken(string $table): array
    {
        $database = TestStorage::owner();
        $relation = 'public.' . $table;
        $broken = [];

        $tenantColumn = true === $database->fetchValue(
            "SELECT attnotnull FROM pg_attribute WHERE attrelid = :relation::regclass AND attname = 'tenant_id' "
            . 'AND NOT attisdropped',
            ['relation' => $relation],
        );
        $rowSecurity = true === $database->fetchValue(
            'SELECT relrowsecurity FROM pg_class WHERE oid = :relation::regclass',
            ['relation' => $relation],
        );
        $onePolicy = 1 === $database->fetchValue(
            "SELECT count(*) FROM pg_policies WHERE schemaname = 'public' AND tablename = :table",
            ['table' => $table],
        );
        if (! $tenantColumn) {
            $broken[] = 'tenant_id NOT NULL';
        }
        if (! $rowSecurity) {
            $broken[] = 'row-level security';
        }
        if (! $onePolicy) {
            $broken[] = 'one policy';
        }

        /** @var list<array{name: string, first: string|null}> $unique */
        $unique = $database->fetchAll(
            'SELECT i.indexrelid::regclass::text AS name, a.attname AS first FROM pg_index i '
            . 'LEFT JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0] '
            . 'WHERE i.indrelid = :relation::regclass AND i.indisunique',
            ['relation' => $relation],
        );
        foreach ($unique as $index) {
            if ($index['first'] !== 'tenant_id' && ! in_array($index['name'], self::INSTANCE_WIDE_INDEXES, true)) {
                $broken[] = 'unique index ' . $index['name'] . ' led by tenant_id';
            }
        }

        /** @var list<array{name: string, first: string|null}> $foreign */
        $foreign = $database->fetchAll(
            'SELECT c.conname AS name, a.attname AS first FROM pg_constraint c '
            . 'LEFT JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1] '
            . "WHERE c.conrelid = :relation::regclass AND c.contype = 'f' "
            . "AND c.confrelid <> 'public.tenants'::regclass",
            ['relation' => $relation],
        );
        foreach ($foreign as $key) {
            if ($key['first'] !== 'tenant_id') {
                $broken[] = 'foreign key ' . $key['name'] . ' led by tenant_id';
            }
        }

        return $broken;
    }
}
