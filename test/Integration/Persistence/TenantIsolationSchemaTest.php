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
 * The tables move in slices (§9, 4 to 8). Until the last, {@see self::STILL_TO_MOVE} lists those that
 * have not, and it **only shrinks**: a table on it that keeps every rule fails the test until it is
 * taken off, and a table off it, a new one included, keeps every rule.
 */
final class TenantIsolationSchemaTest extends IntegrationTestCase
{
    /** Not a tenant's: the tenants themselves, and the migration history. */
    private const array INSTANCE_TABLES = ['schema_migrations', 'tenants'];

    private const array STILL_TO_MOVE = [
        'audit_events',
        'authorization_clients',
        'client_connections',
        'client_grants',
        'client_logos',
        'client_registrations',
        'connections',
        'external_identities',
        'fga_outbox',
        'initial_access_tokens',
        'mfa_factors',
        'mfa_recovery_codes',
        'oauth2_access_tokens',
        'oauth2_authorization_codes',
        'oauth2_clients',
        'oauth2_refresh_tokens',
        'oidc_encryption_keys',
        'oidc_signing_key_certificates',
        'oidc_signing_keys',
        'passkeys',
        'permissions',
        'provisioned_accounts',
        'provisioning_tokens',
        'resource_servers',
        'role_permissions',
        'roles',
        'saml_remote_certificates',
        'saml_service_provider_keys',
        'scim_group_members',
        'scim_groups',
        'user_consents',
        'user_job_outputs',
        'user_jobs',
        'user_roles',
        'users',
        'webhook_deliveries',
        'webhook_endpoints',
    ];

    public function testEveryTenantTableIsIsolatedOrStillListedToMove(): void
    {
        foreach ($this->tables() as $table) {
            $broken = $this->rulesBroken($table);
            if (in_array($table, self::STILL_TO_MOVE, true)) {
                self::assertNotSame([], $broken, $table . ' keeps every rule now: take it off STILL_TO_MOVE.');
            } else {
                self::assertSame([], $broken, $table . ' is a tenant\'s table.');
            }
        }
    }

    public function testTheListNamesOnlyTablesThatExist(): void
    {
        self::assertSame([], array_values(array_diff(self::STILL_TO_MOVE, $this->tables())));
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
            if ($index['first'] !== 'tenant_id') {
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
