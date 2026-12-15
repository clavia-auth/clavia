<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Adapter\Primary\Cli\ChooseUserAccessCommand;
use Clavia\Adapter\Primary\Cli\GrantClientAccessCommand;
use Clavia\Application\Management\Provisioning\AssignRole;
use Clavia\Application\Management\Provisioning\EnsureRole;
use Clavia\Domain\Audit\AuditEventType;
use Clavia\Domain\Authentication\AuthenticationContext;
use Clavia\Domain\Authentication\AuthenticationMethod;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\OAuth2\AccessToken;
use Clavia\Domain\OAuth2\AccessTokenId;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\ResourceServer\SubjectType;
use Clavia\Domain\ResourceServer\UserAccess;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\ScopeSet;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\TestStorage;
use DateTimeImmutable;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

/**
 * User grants and an API's user access policy on the Management API and the shell
 * (docs/design/user-grants.md §5.3 to §5.5): written by a person only, never on a system API over HTTP, and
 * taking access away takes effect now for the tokens held for people.
 */
final class ManagementUserGrantsTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

    private const string REPORTS = 'https://reports.example/api/';

    public function testAPersonSetsAUserGrantAndItIsListedApartFromClientGrants(): void
    {
        $reports = $this->reports();

        $set = $this->put($reports, ['read:reports']);

        self::assertSame(StatusCodeInterface::STATUS_OK, $set->getStatusCode(), (string) $set->getBody());
        $grant = self::document($set);
        self::assertSame('user', $grant['subject_type']);
        self::assertSame(self::TEST_CLIENT_ID, $grant['client_id']);
        self::assertSame(['read:reports'], $grant['scopes']);

        $ofClient = self::document($this->read('/api/v1/clients/' . self::TEST_CLIENT_ID . '/user-grants'));
        $onApi = self::document($this->read('/api/v1/resource-servers/' . $reports->id->value . '/user-grants'));
        $machine = self::document($this->read('/api/v1/clients/' . self::TEST_CLIENT_ID . '/grants'));
        self::assertSame(1, $ofClient['total']);
        self::assertSame(1, $onApi['total']);
        self::assertSame(0, $machine['total'], 'A user grant is no client grant.');
        self::assertSame(['user'], $this->auditDetails(AuditEventType::ClientGranted, 'subject_type'));
    }

    public function testNarrowingOnAGrantedApiRevokesTheTokensHeldForPeopleAndOnAnAllApiNone(): void
    {
        $clock = $this->freezeClock('2026-01-15T10:00:00Z');
        $reports = $this->reports();
        $this->put($reports, ['read:reports', 'write:reports']);
        $before = $this->userTokenOn(self::REPORTS, 'before');

        $clock->advance(1);
        $this->put($reports, ['read:reports']);
        self::assertFalse($this->isRevoked($before), 'An API that admits every application reads no grant.');

        $this->patch($reports, ['user_access' => 'granted']);
        $clock->advance(1);
        $this->put($reports, ['read:reports', 'write:reports']);
        self::assertFalse($this->isRevoked($before), 'Widening takes nothing away.');

        $clock->advance(1);
        $this->put($reports, ['write:reports']);
        self::assertTrue($this->isRevoked($before), 'Narrowing does.');
    }

    public function testRemovingAUserGrantOnAGrantedApiRevokesItsTokensForPeople(): void
    {
        $reports = $this->reports();
        $this->put($reports, ['read:reports']);
        $this->patch($reports, ['user_access' => 'granted']);
        $before = $this->userTokenOn(self::REPORTS, 'before');

        $removed = $this->api(RequestMethodInterface::METHOD_DELETE, $this->path($reports), token: $this->person());
        $again = $this->api(RequestMethodInterface::METHOD_DELETE, $this->path($reports), token: $this->person());

        self::assertSame(
            StatusCodeInterface::STATUS_NO_CONTENT,
            $removed->getStatusCode(),
            (string) $removed->getBody(),
        );
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $again->getStatusCode());
        self::assertTrue($this->isRevoked($before));
        self::assertSame(['user'], $this->auditDetails(AuditEventType::ClientGrantRevoked, 'subject_type'));
    }

    public function testWhatAUserGrantCannotBeIsRefusedWhereItIsMade(): void
    {
        $reports = $this->reports();
        $machine = $this->adminToken(['update:client_grants', 'read:client_grants']);
        $this->person();

        $byAMachine = $this->api(
            RequestMethodInterface::METHOD_PUT,
            $this->path($reports),
            ['scopes' => []],
            token: $machine,
        );
        $onASystemApi = $this->api(
            RequestMethodInterface::METHOD_PUT,
            $this->path($this->managementApi()),
            ['scopes' => []],
            token: $this->person(),
        );
        $forAMachineOnly = $this->api(
            RequestMethodInterface::METHOD_PUT,
            '/api/v1/clients/' . self::TEST_M2M_CLIENT_ID . '/user-grants/' . $reports->id->value,
            ['scopes' => []],
            token: $this->person(),
        );
        $undefined = $this->put($reports, ['delete:everything']);

        self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $byAMachine->getStatusCode());
        self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $onASystemApi->getStatusCode());
        self::assertStringContainsString('--for-people', (string) self::document($onASystemApi)['detail']);
        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $forAMachineOnly->getStatusCode());
        self::assertStringContainsString('acts for nobody', (string) $forAMachineOnly->getBody());
        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $undefined->getStatusCode());
    }

    public function testSwitchingAnApiToGrantedRevokesTheTokensOfApplicationsWithoutAUserGrant(): void
    {
        $reports = $this->reports();
        $this->put($reports, ['read:reports']);
        $granted = $this->userTokenOn(self::REPORTS, 'granted');
        // Minted while the API read no grant, so wider than it.
        $wider = $this->userTokenOn(self::REPORTS, 'wider', scope: 'openid read:reports write:reports');
        $ungranted = $this->userTokenOn(self::REPORTS, 'ungranted', self::TEST_CONFIDENTIAL_CLIENT_ID);
        $machine = $this->machineTokenOn($reports);

        $switched = $this->patch($reports, ['user_access' => 'granted']);

        self::assertSame(StatusCodeInterface::STATUS_OK, $switched->getStatusCode(), (string) $switched->getBody());
        self::assertSame('granted', self::document($switched)['user_access']);
        self::assertFalse($this->isRevoked($granted));
        self::assertTrue($this->isRevoked($wider), 'A granted application keeps no token wider than its grant.');
        self::assertTrue($this->isRevoked($ungranted));
        self::assertFalse($this->isRevoked($machine), "A machine's own token is its client grant's business.");
        $fields = $this->auditDetails(AuditEventType::ResourceServerUpdated, 'fields', any: true);
        self::assertContains(['user_access'], $fields);

        $back = $this->patch($reports, ['user_access' => 'all']);
        self::assertSame('all', self::document($back)['user_access']);
    }

    public function testAnApiIsCreatedGrantedAndASystemApisPolicyIsTheShells(): void
    {
        $this->reports();

        $created = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/resource-servers', [
            'identifier' => 'https://billing.example/api/',
            'user_access' => 'granted',
        ], token: $this->adminToken());
        $system = $this->patch($this->managementApi(), ['user_access' => 'granted']);

        self::assertSame(StatusCodeInterface::STATUS_CREATED, $created->getStatusCode(), (string) $created->getBody());
        self::assertSame('granted', self::document($created)['user_access']);
        self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $system->getStatusCode());
        self::assertStringContainsString('clavia apis:user-access', (string) self::document($system)['detail']);
    }

    public function testTheShellWritesUserGrantsAndPoliciesSystemApisIncluded(): void
    {
        $this->reports();
        $management = $this->managementApi();

        $grant = new CommandTester($this->container()->get(GrantClientAccessCommand::class));
        $choose = new CommandTester($this->container()->get(ChooseUserAccessCommand::class));

        // As `bin/clavia` runs it with no `--tenant`: in the system tenant's scope.
        $granted = $this->inSystemTenant(static fn (): int => $grant->execute([
            'client_id' => self::TEST_CLIENT_ID,
            '--audience' => self::MANAGEMENT_API,
            '--scope' => 'read:users',
            '--for-people' => true,
        ]));
        self::assertSame(Command::SUCCESS, $granted, $grant->getDisplay());
        self::assertStringContainsString('for people', $grant->getDisplay(true));
        self::assertSame(Command::SUCCESS, $choose->execute([
            'identifier' => self::MANAGEMENT_API,
            'policy' => 'granted',
        ]), $choose->getDisplay());
        $unknown = $choose->execute(['identifier' => self::MANAGEMENT_API, 'policy' => 'some']);
        self::assertSame(Command::INVALID, $unknown);

        $stored = $this->container()->get(ResourceServerRepository::class)->find($management->id);
        self::assertSame(UserAccess::Granted, $stored?->userAccess);
        self::assertSame('read:users', $this->container()->get(ClientGrantRepository::class)->find(
            ClientId::fromString(self::TEST_CLIENT_ID),
            $management->id,
            SubjectType::User,
        )?->scopes->toString());
    }

    /** The Reports API, the public client and the confidential one, the machine client, and no grant. */
    private function reports(): ResourceServer
    {
        $this->adminToken();
        $this->confidentialClient();
        $this->person();

        return $this->anApi(self::REPORTS, ['read:reports', 'write:reports']);
    }

    /**
     * @param list<string> $scopes
     */
    private function put(ResourceServer $api, array $scopes): ResponseInterface
    {
        return $this->api(
            RequestMethodInterface::METHOD_PUT,
            $this->path($api),
            ['scopes' => $scopes],
            token: $this->person(),
        );
    }

    /**
     * @param array<string, mixed> $changes
     */
    private function patch(ResourceServer $api, array $changes): ResponseInterface
    {
        return $this->api(
            RequestMethodInterface::METHOD_PATCH,
            '/api/v1/resource-servers/' . $api->id->value,
            $changes,
            token: $this->adminToken(),
        );
    }

    private function read(string $path): ResponseInterface
    {
        return $this->api(RequestMethodInterface::METHOD_GET, $path, token: $this->person());
    }

    private function path(ResourceServer $api): string
    {
        return '/api/v1/clients/' . self::TEST_CLIENT_ID . '/user-grants/' . $api->id->value;
    }

    /** An administrator's token for the Management API, from their sign-in to the dashboard. */
    private function person(): string
    {
        $value = 'person-token-user-grants';
        $tokens = $this->container()->get(AccessTokenRepository::class);
        if ($tokens->findByDigest(Digest::of($value)) !== null) {
            return $value;
        }
        $this->user();
        $this->container()->get(EnsureRole::class)('Administrator', 'All of it.', $this->managementApi()->identifier);
        $this->container()->get(AssignRole::class)('Administrator', self::TEST_USER_EMAIL);
        $clients = $this->container()->get(ClientRepository::class);
        if ($clients->find(ClientId::fromString(self::TEST_CLIENT_ID)) === null) {
            $this->publicClient();
        }

        return $this->userTokenOn(self::MANAGEMENT_API, $value, scope: 'read:client_grants update:client_grants');
    }

    /** A token `$client` holds for the test user on an API: `$value` is the token itself. */
    private function userTokenOn(
        string $audience,
        string $value,
        string $client = self::TEST_CLIENT_ID,
        string $scope = 'read:reports',
    ): string {
        $this->container()->get(AccessTokenRepository::class)->add(AccessToken::issueForUser(
            AccessTokenId::generate(new SeededRandomSource(crc32($value))),
            Digest::of($value),
            ClientId::fromString($client),
            $this->user()->id,
            Audience::fromString($audience),
            ScopeSet::fromString($scope),
            new DateTimeImmutable(),
            3600,
            AuthenticationContext::reconstitute(new DateTimeImmutable('-1 minute'), [AuthenticationMethod::Password]),
        ));

        return $value;
    }

    private function machineTokenOn(ResourceServer $api): string
    {
        $this->grantClient($this->m2mClientOnly(), $api, 'read:reports');
        $response = $this->requestMachineToken(['audience' => self::REPORTS]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode(), (string) $response->getBody());
        $token = self::json($response)['access_token'];
        self::assertIsString($token);

        return $token;
    }

    private function m2mClientOnly(): Client
    {
        $client = $this->container()->get(ClientRepository::class)
            ->find(ClientId::fromString(self::TEST_M2M_CLIENT_ID));
        self::assertNotNull($client);

        return $client;
    }

    private function isRevoked(string $token): bool
    {
        $stored = $this->container()->get(AccessTokenRepository::class)->findByDigest(Digest::of($token));
        self::assertNotNull($stored);

        return $stored->isRevoked();
    }

    /**
     * One detail of every audit event of a type, oldest first: on the Reports API's grants, or of any.
     *
     * @return list<mixed>
     */
    private function auditDetails(AuditEventType $type, string $detail, bool $any = false): array
    {
        $rows = TestStorage::database()->fetchAll(
            'SELECT details::text AS details FROM audit_events WHERE type = :type ORDER BY occurred_at, id',
            ['type' => $type->value],
        );

        return array_values(array_map(static function (array $row) use ($detail): mixed {
            self::assertIsString($row['details']);
            $details = json_decode($row['details'], true, flags: JSON_THROW_ON_ERROR);
            self::assertIsArray($details);

            return $details[$detail] ?? null;
        }, array_filter($rows, static function (array $row) use ($any): bool {
            return $any || str_contains((string) $row['details'], 'reports.example');
        })));
    }
}
