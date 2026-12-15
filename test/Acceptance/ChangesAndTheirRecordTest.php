<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\TestStorage;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;

/**
 * A change and its record are one (#459): the audit event, the webhook outbox and the identity feed's outbox are
 * written in the transaction of the change, so a change whose recording fails is not made at all. Here the database
 * refuses the audit row of a role's deletion, as a full disk or a lost connection would: the role stays, and so do
 * its holders.
 */
final class ChangesAndTheirRecordTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

    private const string ROLES = '/api/v1/roles';

    #[\Override]
    protected function tearDown(): void
    {
        TestStorage::database()->executeScript(
            'DROP TRIGGER IF EXISTS refuse_role_deleted ON audit_events;
             DROP FUNCTION IF EXISTS refuse_role_deleted();',
        );
        parent::tearDown();
    }

    public function testADeletionWhoseRecordFailsLeavesTheRoleInPlace(): void
    {
        $token = $this->adminToken();
        $created = $this->api(RequestMethodInterface::METHOD_POST, self::ROLES, ['name' => 'Support']);
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $created->getStatusCode(), (string) $created->getBody());
        $id = (string) self::document($created)['id'];
        TestStorage::database()->executeScript(
            "CREATE FUNCTION refuse_role_deleted() RETURNS trigger LANGUAGE plpgsql AS \$\$
             BEGIN
                 IF NEW.type = 'role.deleted' THEN
                     RAISE EXCEPTION 'the trail cannot be written';
                 END IF;
                 RETURN NEW;
             END \$\$;
             CREATE TRIGGER refuse_role_deleted BEFORE INSERT ON audit_events
                 FOR EACH ROW EXECUTE FUNCTION refuse_role_deleted();",
        );

        $refused = $this->request(
            RequestMethodInterface::METHOD_DELETE,
            self::ROLES . '/' . $id,
            ['Authorization' => 'Bearer ' . $token],
            self::MANAGEMENT_HOST,
        );

        self::assertSame(StatusCodeInterface::STATUS_INTERNAL_SERVER_ERROR, $refused->getStatusCode());
        self::assertSame(
            1,
            TestStorage::database()->fetchValue('SELECT count(*) FROM roles WHERE id = :id', ['id' => $id]),
            'The role was deleted with nothing to say so.',
        );
    }
}
