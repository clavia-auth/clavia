<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Integration\Persistence;

use Clavia\Adapter\Secondary\Persistence\PhpDb\Database;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PostgresUrl;
use Clavia\Adapter\Secondary\Persistence\PhpDb\RowSecurityBypassed;
use Clavia\Application\Tenancy\NoTenantInScope;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\IntegrationTestCase;
use ClaviaTest\Support\TestEnvironment;
use ClaviaTest\Support\TestStorage;
use ClaviaTest\Support\TestTenancy;
use Throwable;

/**
 * docs/design/multi-tenancy.md §2, §7 rules 2 and 3: the application connects as a role row-level
 * security binds, refused otherwise before any row is read, and its connection names the tenant in
 * scope, or none.
 */
final class ApplicationRoleTest extends IntegrationTestCase
{
    private const string ACME = '6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b';

    #[\Override]
    protected function tearDown(): void
    {
        TestStorage::owner()->executeScript('DROP TABLE IF EXISTS ownership_probe');
        parent::tearDown();
    }

    public function testASuperuserIsRefusedAtItsFirstStatement(): void
    {
        // The test database's owner is the image's superuser, as Compose and CI make it.
        $this->assertRefused(TestEnvironment::ownerDatabaseUrl(), 'is a superuser');
    }

    public function testARoleThatBypassesRowSecurityIsRefused(): void
    {
        $this->role('clavia_test_bypass', 'BYPASSRLS');

        $this->assertRefused($this->urlAs('clavia_test_bypass'), 'has BYPASSRLS');
    }

    public function testTheTablesOwnerIsRefusedAndSoIsAMemberOfItsRole(): void
    {
        $this->role('clavia_test_owner', '');
        $this->role('clavia_test_member', '');
        $owner = TestStorage::owner();
        $owner->executeScript('CREATE TABLE ownership_probe (id integer)');
        $owner->executeScript('ALTER TABLE ownership_probe OWNER TO clavia_test_owner');
        $owner->executeScript('GRANT clavia_test_owner TO clavia_test_member');

        $this->assertRefused($this->urlAs('clavia_test_owner'), 'owns tables');
        $this->assertRefused($this->urlAs('clavia_test_member'), 'owns tables');
    }

    public function testTheApplicationRoleIsAcceptedAndNamesTheTenantInScopeOrNone(): void
    {
        $scope = TestTenancy::scope();
        $database = Database::application(PostgresUrl::parse(TestEnvironment::databaseUrl()), $scope);
        $current = static fn (): mixed => $database->fetchValue('SELECT clavia_current_tenant()');

        self::assertNull($current(), 'Outside a scope: no tenant, so no policy matches.');
        self::assertSame(TenantId::SYSTEM, $scope->within(TenantIdentity::system(), $current));
        self::assertSame(self::ACME, $scope->within(self::acme(), $current));
        self::assertNull($current(), 'The scope over, the connection names none again.');
    }

    public function testARolledBackTransactionDoesNotLeaveTheConnectionInAnotherTenant(): void
    {
        $scope = TestTenancy::scope();
        $database = Database::application(PostgresUrl::parse(TestEnvironment::databaseUrl()), $scope);
        $current = static fn (): mixed => $database->fetchValue('SELECT clavia_current_tenant()');

        self::assertNull($current());
        $database->beginTransaction();
        self::assertSame(self::ACME, $scope->within(self::acme(), $current));
        // PostgreSQL undoes a setting made in a transaction that rolls back: here the return to no tenant.
        $database->rollBack();

        self::assertNull($current());
        self::assertSame(self::ACME, $scope->within(self::acme(), $current));
    }

    public function testThePoliciesBindTheApplicationRole(): void
    {
        $scope = TestTenancy::scope();
        $database = Database::application(PostgresUrl::parse(TestEnvironment::databaseUrl()), $scope);
        $insert = static fn (): int => $database->execute(
            'INSERT INTO tenants (id, slug, name, is_system, created_at) '
            . "VALUES ('" . self::ACME . "', 'acme', 'Acme', false, now())",
        );

        foreach ([null, self::acme()] as $tenant) {
            try {
                $tenant === null ? $insert() : $scope->within($tenant, $insert);
                self::fail('A tenant was written outside the system tenant\'s scope.');
            } catch (Throwable $refused) {
                self::assertStringContainsString('row-level security', $refused->getMessage());
            }
        }

        self::assertSame(1, $scope->within(TenantIdentity::system(), $insert));
        self::assertSame(2, $database->fetchValue('SELECT count(*) FROM tenants'), 'Every tenant is read.');
    }

    public function testOutsideAScopeEveryTenantTableShowsNothingAndTakesNothing(): void
    {
        // A row of the system tenant's, written in its scope (the test holds it).
        TestStorage::database()->execute(
            'INSERT INTO users (id, email, connection) '
            . "VALUES ('6a7f3c1e-2b4d-4e5f-8a9b-0c1d2e3f4a5b', 'a@b.c', 'password')",
        );
        $database = Database::application(PostgresUrl::parse(TestEnvironment::databaseUrl()), TestTenancy::scope());

        self::assertSame(0, $database->fetchValue('SELECT count(*) FROM users'), 'The policy matches no row.');
        try {
            $database->execute(
                "INSERT INTO users (id, email, connection) VALUES (gen_random_uuid(), 'x@y.z', 'password')",
            );
            self::fail('A row was written outside any scope.');
        } catch (Throwable $refused) {
            // No tenant to default to: the policy, or the column's NOT NULL, refuses it.
            self::assertMatchesRegularExpression('/row-level security|tenant_id/', $refused->getMessage());
        }
        try {
            $database->fetchValue('SELECT count(*) FROM users WHERE tenant_id = :tenant');
            self::fail('A statement naming its tenant ran outside a scope.');
        } catch (NoTenantInScope) {
            // Refused before it was sent.
        }
    }

    private function assertRefused(string $url, string $why): void
    {
        $database = Database::application(PostgresUrl::parse($url), new TenantScope(TestTenancy::instance()));

        foreach (['the first statement', 'any later one'] as $which) {
            try {
                $database->fetchValue('SELECT 1');
                self::fail(sprintf('A role that %s was accepted at %s.', $why, $which));
            } catch (RowSecurityBypassed $refused) {
                self::assertStringContainsString($why, $refused->getMessage());
            }
        }
    }

    private function role(string $name, string $attributes): void
    {
        TestStorage::owner()->executeScript(sprintf(
            "DO \$\$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '%1\$s') THEN "
            . "CREATE ROLE %1\$s LOGIN PASSWORD '%1\$s' %2\$s; END IF; END \$\$",
            $name,
            $attributes,
        ));
    }

    private function urlAs(string $role): string
    {
        return (string) preg_replace(
            '#^(postgres(?:ql)?://)[^@/]*@#',
            '$1' . $role . ':' . $role . '@',
            TestEnvironment::ownerDatabaseUrl(),
            1,
        );
    }

    private static function acme(): TenantIdentity
    {
        return TenantIdentity::of(TenantId::fromString(self::ACME), TenantSlug::fromString('acme'));
    }
}
