<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Domain\Audit\AuditEventType;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\TestStorage;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;

/**
 * Organisations and their members in the Management API (#511, docs/design/multi-tenancy-organisations.md §2, slice
 * 1): made, read, renamed and deleted; any person of the tenant a member of several; each change in the trail; every
 * answer the document's.
 */
final class ManagementOrganizationsTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

    private const string ORGANIZATIONS = '/api/v1/organizations';

    public function testAnOrganizationIsMadeReadRenamedAndDeleted(): void
    {
        $this->adminToken();

        $created = $this->api(RequestMethodInterface::METHOD_POST, self::ORGANIZATIONS, [
            'name' => 'initech',
            'metadata' => ['region' => 'eu', 'plan' => 'enterprise'],
        ]);

        self::assertSame(StatusCodeInterface::STATUS_CREATED, $created->getStatusCode(), (string) $created->getBody());
        $organization = self::document($created);
        self::assertIsString($organization['id']);
        self::assertMatchesRegularExpression('/^org_[A-Za-z0-9]{16}$/', $organization['id']);
        self::assertSame('initech', $organization['name']);
        self::assertSame('initech', $organization['display_name'], 'The name, when no display name is given.');
        self::assertSame(['plan' => 'enterprise', 'region' => 'eu'], $organization['metadata'], 'Keys sorted.');
        $one = self::ORGANIZATIONS . '/' . $organization['id'];
        self::assertSame($one, $created->getHeaderLine('Location'));

        self::assertSame($organization, self::document($this->api(RequestMethodInterface::METHOD_GET, $one)));
        $renamed = self::document($this->api(RequestMethodInterface::METHOD_PATCH, $one, [
            'name' => 'initrode',
            'display_name' => 'Initrode',
        ]));
        self::assertSame($organization['id'], $renamed['id'], 'The id never changes.');
        self::assertSame(['initrode', 'Initrode'], [$renamed['name'], $renamed['display_name']]);
        self::assertSame($organization['metadata'], $renamed['metadata'], 'Kept when not sent.');

        $listed = self::document($this->api(RequestMethodInterface::METHOD_GET, self::ORGANIZATIONS, query: [
            'q' => 'INITRODE',
        ]));
        self::assertSame(1, $listed['total']);

        self::assertSame(
            StatusCodeInterface::STATUS_NO_CONTENT,
            $this->api(RequestMethodInterface::METHOD_DELETE, $one)->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_NOT_FOUND,
            $this->api(RequestMethodInterface::METHOD_GET, $one)->getStatusCode(),
        );
        self::assertSame(
            ['organization.created', 'organization.updated', 'organization.deleted'],
            array_column(TestStorage::database()->fetchAll(
                "SELECT type FROM audit_events WHERE type LIKE 'organization.%' ORDER BY occurred_at, id",
            ), 'type'),
        );
        $updated = TestStorage::database()->fetchOne(
            'SELECT details::text AS details FROM audit_events WHERE type = :type',
            ['type' => AuditEventType::OrganizationUpdated->value],
        );
        self::assertIsArray($updated);
        self::assertSame('{"fields": ["name", "display_name"]}', $updated['details'], 'The fields, never the values.');
    }

    public function testANameIsTheTenantsOnceAndHeldToItsRules(): void
    {
        $this->adminToken();
        $this->api(RequestMethodInterface::METHOD_POST, self::ORGANIZATIONS, ['name' => 'initech']);

        $taken = $this->api(RequestMethodInterface::METHOD_POST, self::ORGANIZATIONS, ['name' => 'initech']);
        self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $taken->getStatusCode());
        self::assertStringNotContainsString('initech', (string) $taken->getBody(), 'The value is never repeated.');

        $metadata = $this->api(RequestMethodInterface::METHOD_POST, self::ORGANIZATIONS, [
            'name' => 'globex',
            'metadata' => ['not a key' => true],
        ]);
        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $metadata->getStatusCode());
        self::assertSame('/metadata', self::document($metadata)['errors'][0]['pointer'] ?? null);

        $badName = $this->api(RequestMethodInterface::METHOD_POST, self::ORGANIZATIONS, ['name' => 'Globex Corp']);
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $badName->getStatusCode(), 'The contract says no.');
    }

    public function testAnyPersonOfTheTenantBelongsToAsManyAsTheyJoin(): void
    {
        $this->adminToken();
        [$ada, $grace] = [$this->aPerson('ada@initech.example'), $this->aPerson('grace@initech.example')];
        $initech = $this->anOrganization('initech');
        $globex = $this->anOrganization('globex');

        foreach ([$initech, $globex] as $organization) {
            self::assertSame(StatusCodeInterface::STATUS_NO_CONTENT, $this->api(
                RequestMethodInterface::METHOD_POST,
                self::ORGANIZATIONS . '/' . $organization . '/members',
                ['user_ids' => [$ada]],
            )->getStatusCode());
        }
        $this->api(RequestMethodInterface::METHOD_POST, self::ORGANIZATIONS . '/' . $initech . '/members', [
            'user_ids' => [$grace, $ada],
        ]);

        $members = self::document($this->api(
            RequestMethodInterface::METHOD_GET,
            self::ORGANIZATIONS . '/' . $initech . '/members',
        ));
        self::assertSame(2, $members['total']);
        self::assertSame(['globex', 'initech'], array_column(self::document($this->api(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/users/' . $ada . '/organizations',
        )), 'name'));

        self::assertSame(StatusCodeInterface::STATUS_NO_CONTENT, $this->api(
            RequestMethodInterface::METHOD_DELETE,
            self::ORGANIZATIONS . '/' . $initech . '/members/' . $ada,
        )->getStatusCode());
        self::assertSame(['globex'], array_column(self::document($this->api(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/users/' . $ada . '/organizations',
        )), 'name'));
        // Each change once: Ada added to two, Grace to one, Ada taken out of one; adding again records nothing.
        self::assertSame(
            ['organization.member_added' => 3, 'organization.member_removed' => 1],
            array_column(TestStorage::database()->fetchAll(
                "SELECT type, count(*)::int AS n FROM audit_events WHERE type LIKE 'organization.member_%'"
                . ' GROUP BY type ORDER BY type',
            ), 'n', 'type'),
        );
    }

    public function testMembersOfNoOneAndOfNothingAreRefusedWhole(): void
    {
        $this->adminToken();
        $initech = $this->anOrganization('initech');
        $ada = $this->aPerson('ada@initech.example');

        $nobody = $this->api(RequestMethodInterface::METHOD_POST, self::ORGANIZATIONS . '/' . $initech . '/members', [
            'user_ids' => [$ada, '00000000-0000-4000-8000-00000000dead'],
        ]);
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $nobody->getStatusCode());
        self::assertSame(0, self::document($this->api(
            RequestMethodInterface::METHOD_GET,
            self::ORGANIZATIONS . '/' . $initech . '/members',
        ))['total'], 'Nobody added: refused whole.');
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $this->api(
            RequestMethodInterface::METHOD_GET,
            self::ORGANIZATIONS . '/org_NOTHINGAAAAAAAAA/members',
        )->getStatusCode());
    }

    /** #512: a person's roles, and so what they hold, differ in and out of an organisation. */
    public function testAPersonHoldsTheRolesGivenInAnOrganizationThereAlone(): void
    {
        $this->adminToken();
        $api = self::document($this->api(RequestMethodInterface::METHOD_POST, '/api/v1/resource-servers', [
            'identifier' => 'https://reports.example/api',
            'name' => 'Reports API',
            'permissions' => [['value' => 'read:reports'], ['value' => 'write:reports']],
        ]));
        self::assertIsString($api['id']);
        $reader = $this->aRole('Report reader', $api['id'], 'read:reports');
        $editor = $this->aRole('Report editor', $api['id'], 'write:reports');
        $ada = $this->aPerson('ada@initech.example');
        [$initech, $globex] = [$this->anOrganization('initech'), $this->anOrganization('globex')];
        foreach ([$initech, $globex] as $organization) {
            $this->api(RequestMethodInterface::METHOD_POST, self::ORGANIZATIONS . '/' . $organization . '/members', [
                'user_ids' => [$ada],
            ]);
        }
        $this->api(RequestMethodInterface::METHOD_PUT, '/api/v1/users/' . $ada . '/roles', ['role_ids' => [$reader]]);
        $roles = self::ORGANIZATIONS . '/' . $initech . '/members/' . $ada . '/roles';

        self::assertSame(StatusCodeInterface::STATUS_NO_CONTENT, $this->api(
            RequestMethodInterface::METHOD_POST,
            $roles,
            ['role_ids' => [$editor]],
        )->getStatusCode());

        $held = fn (?string $organization): array => array_column(self::document($this->api(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/users/' . $ada . '/permissions',
            query: $organization === null ? [] : ['organization' => $organization],
        )), 'value');
        self::assertSame(['read:reports'], $held(null), 'Outside any organization: the tenant-wide role alone.');
        self::assertSame(['read:reports', 'write:reports'], $held($initech), 'In Initech: its role too.');
        self::assertSame(['read:reports'], $held($globex), 'Not in another.');
        self::assertSame(
            ['Report editor'],
            array_column(self::document($this->api(RequestMethodInterface::METHOD_GET, $roles)), 'name'),
        );
        self::assertSame(['Report reader'], array_column(self::document($this->api(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/users/' . $ada . '/roles',
        )), 'name'), 'Not held tenant-wide.');
        $given = TestStorage::database()->fetchOne(
            "SELECT details->>'organization' AS organization FROM audit_events"
            . " WHERE type = 'user.roles_changed' AND details->'given' IS NOT NULL"
            . ' ORDER BY occurred_at DESC, id LIMIT 1',
        );
        self::assertSame($initech, $given['organization'] ?? null, 'The trail says where.');

        // Taken there, the tenant-wide role stays; leaving the organization takes whatever was given there.
        self::assertSame(
            StatusCodeInterface::STATUS_NO_CONTENT,
            $this->api(RequestMethodInterface::METHOD_DELETE, $roles . '/' . $editor)->getStatusCode(),
        );
        self::assertSame(['read:reports'], $held($initech));
        $this->api(RequestMethodInterface::METHOD_POST, $roles, ['role_ids' => [$editor]]);
        $this->api(RequestMethodInterface::METHOD_DELETE, self::ORGANIZATIONS . '/' . $initech . '/members/' . $ada);
        self::assertSame(['read:reports'], $held($initech));
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $this->api(
            RequestMethodInterface::METHOD_POST,
            $roles,
            ['role_ids' => [$editor]],
        )->getStatusCode(), 'A role is given to a member alone.');
    }

    public function testTheMembersAreAccountsAndReadingThemNeedsReadUsers(): void
    {
        $this->adminToken();
        $initech = $this->anOrganization('initech');
        $this->adminToken(['read:organizations']);

        $refused = $this->api(RequestMethodInterface::METHOD_GET, self::ORGANIZATIONS . '/' . $initech . '/members');

        self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $refused->getStatusCode());
        $this->adminToken(['read:organizations', 'read:users']);
        self::assertSame(StatusCodeInterface::STATUS_OK, $this->api(
            RequestMethodInterface::METHOD_GET,
            self::ORGANIZATIONS . '/' . $initech . '/members',
        )->getStatusCode());
    }

    public function testEachOperationAsksItsScope(): void
    {
        $this->adminToken(['read:organizations']);

        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->api(RequestMethodInterface::METHOD_GET, self::ORGANIZATIONS)->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_FORBIDDEN,
            $this->api(RequestMethodInterface::METHOD_POST, self::ORGANIZATIONS, ['name' => 'acme'])->getStatusCode(),
        );
    }

    private function anOrganization(string $name): string
    {
        $created = self::document(
            $this->api(RequestMethodInterface::METHOD_POST, self::ORGANIZATIONS, ['name' => $name]),
        );
        self::assertIsString($created['id']);

        return $created['id'];
    }

    private function aRole(string $name, string $api, string $permission): string
    {
        $role = self::document($this->api(RequestMethodInterface::METHOD_POST, '/api/v1/roles', [
            'name' => $name,
            'permissions' => [['resource_server_id' => $api, 'value' => $permission]],
        ]));
        self::assertIsString($role['id']);

        return $role['id'];
    }

    private function aPerson(string $email): string
    {
        $created = self::document(
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/users', ['email' => $email]),
        );
        self::assertIsString($created['id']);

        return $created['id'];
    }
}
