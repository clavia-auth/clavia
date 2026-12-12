<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Application\Management\Provisioning\AssignRole;
use Clavia\Application\Management\Provisioning\EnsureRole;
use Clavia\Domain\Audit\AuditEventType;
use Clavia\Domain\Authentication\AuthenticationContext;
use Clavia\Domain\Authentication\AuthenticationMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\OAuth2\AccessToken;
use Clavia\Domain\OAuth2\AccessTokenId;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\ResourceServer\SubjectType;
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

/**
 * Writing client grants on the Management API (docs/design/client-grants.md §5.1, §5.2): by a person only,
 * never on a system API, and taking access away takes effect now.
 */
final class ManagementClientGrantWritesTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

    private const string REPORTS = 'https://reports.example/api/';

    public function testAPersonGrantsAMachineClientAndItsTokenFollows(): void
    {
        $reports = $this->reports();

        $set = $this->put($reports, ['read:reports', 'write:reports']);

        self::assertSame(StatusCodeInterface::STATUS_OK, $set->getStatusCode(), (string) $set->getBody());
        $grant = self::document($set);
        self::assertSame(self::TEST_M2M_CLIENT_ID, $grant['client_id']);
        self::assertSame(self::REPORTS, $grant['audience']);
        self::assertSame(['read:reports', 'write:reports'], $grant['scopes']);
        self::assertFalse($grant['is_system']);
        $token = $this->requestMachineToken(['audience' => self::REPORTS]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $token->getStatusCode(), (string) $token->getBody());
        self::assertSame('read:reports write:reports', self::json($token)['scope']);
        self::assertSame(
            [null],
            $this->auditDetails(AuditEventType::ClientGranted, 'previous_scope'),
            'A first grant held nothing before.',
        );
    }

    public function testNarrowingAGrantRevokesTheTokensTheClientHoldsThereAndWideningNone(): void
    {
        $clock = $this->freezeClock('2026-01-15T10:00:00Z');
        $reports = $this->reports();
        $this->put($reports, ['read:reports']);
        $before = $this->machineToken();

        $clock->advance(1);
        $this->put($reports, ['read:reports', 'write:reports']);
        self::assertFalse($this->isRevoked($before), 'Widening takes nothing away.');

        $clock->advance(1);
        $this->put($reports, ['write:reports']);
        self::assertTrue($this->isRevoked($before), 'Narrowing does.');
        $refused = $this->requestMachineToken(['audience' => self::REPORTS, 'scope' => 'read:reports']);
        self::assertSame('invalid_scope', self::json($refused)['error']);
        self::assertSame(
            [null, 'read:reports', 'read:reports write:reports'],
            $this->auditDetails(AuditEventType::ClientGranted, 'previous_scope'),
        );
    }

    public function testAnEmptyGrantKeepsTheBindingWithNothingInIt(): void
    {
        $reports = $this->reports();

        $set = $this->put($reports, []);

        self::assertSame([], self::document($set)['scopes']);
        $token = $this->requestMachineToken(['audience' => self::REPORTS, 'scope' => 'read:reports']);
        self::assertSame('invalid_scope', self::json($token)['error']);
    }

    public function testRemovingAGrantRevokesItsTokensAndRefusesTheNext(): void
    {
        $reports = $this->reports();
        $this->put($reports, ['read:reports']);
        $before = $this->machineToken();

        $removed = $this->api(RequestMethodInterface::METHOD_DELETE, $this->path($reports), token: $this->person());
        $again = $this->api(RequestMethodInterface::METHOD_DELETE, $this->path($reports), token: $this->person());

        self::assertSame(
            StatusCodeInterface::STATUS_NO_CONTENT,
            $removed->getStatusCode(),
            (string) $removed->getBody(),
        );
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $again->getStatusCode(), 'No grant left to remove.');
        self::assertTrue($this->isRevoked($before));
        $next = $this->requestMachineToken(['audience' => self::REPORTS]);
        self::assertSame('access_denied', self::json($next)['error']);
        self::assertSame(['read:reports'], $this->auditDetails(AuditEventType::ClientGrantRevoked, 'previous_scope'));
    }

    public function testAMachineTokenWritesNoGrantWhateverItsScopes(): void
    {
        $reports = $this->reports();
        $machine = $this->adminToken(['update:client_grants', 'read:client_grants']);

        $set = $this->api(
            RequestMethodInterface::METHOD_PUT,
            $this->path($reports),
            ['scopes' => ['read:reports']],
            token: $machine,
        );
        $removed = $this->api(RequestMethodInterface::METHOD_DELETE, $this->path($reports), token: $machine);

        foreach ([$set, $removed] as $refused) {
            self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $refused->getStatusCode());
            self::assertSame('application/problem+json', $refused->getHeaderLine('Content-Type'));
            self::assertSame('', $refused->getHeaderLine('WWW-Authenticate'), 'No scope would help.');
        }
        self::assertNull($this->container()->get(ClientGrantRepository::class)->find(
            ClientId::fromString(self::TEST_M2M_CLIENT_ID),
            $reports->id,
            SubjectType::Client,
        ));
    }

    public function testASystemApiIsGrantedFromTheShellOnly(): void
    {
        $this->reports();
        $management = $this->managementApi();

        $set = $this->api(
            RequestMethodInterface::METHOD_PUT,
            $this->path($management),
            ['scopes' => ['read:users']],
            token: $this->person(),
        );
        $removed = $this->api(RequestMethodInterface::METHOD_DELETE, $this->path($management), token: $this->person());

        self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $set->getStatusCode());
        self::assertStringContainsString('clavia clients:grant', (string) self::document($set)['detail']);
        self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $removed->getStatusCode());
        self::assertNotNull(
            $this->container()->get(ClientGrantRepository::class)->find(
                ClientId::fromString(self::TEST_M2M_CLIENT_ID),
                $management->id,
                SubjectType::Client,
            ),
            'The grant the shell wrote stays.',
        );
    }

    public function testWhatAGrantCannotBeIsRefusedWhereItIsMade(): void
    {
        $reports = $this->reports();
        $this->publicClient();

        $undefined = $this->put($reports, ['read:reports', 'delete:everything']);
        $notMachine = $this->api(
            RequestMethodInterface::METHOD_PUT,
            '/api/v1/clients/' . self::TEST_CLIENT_ID . '/grants/' . $reports->id->value,
            ['scopes' => ['read:reports']],
            token: $this->person(),
        );
        $noClient = $this->api(
            RequestMethodInterface::METHOD_PUT,
            '/api/v1/clients/nobody/grants/' . $reports->id->value,
            ['scopes' => []],
            token: $this->person(),
        );
        $noApi = $this->api(
            RequestMethodInterface::METHOD_PUT,
            '/api/v1/clients/' . self::TEST_M2M_CLIENT_ID . '/grants/rs_0000000000000000',
            ['scopes' => []],
            token: $this->person(),
        );

        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $undefined->getStatusCode());
        $errors = self::document($undefined)['errors'];
        self::assertIsArray($errors);
        self::assertSame(['/scopes'], array_column($errors, 'pointer'));
        self::assertStringContainsString('delete:everything', (string) $undefined->getBody());
        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $notMachine->getStatusCode());
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $noClient->getStatusCode());
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $noApi->getStatusCode());
    }

    /** The Reports API, the machine client (granted the Management API by the shell's fixture), and no grant. */
    private function reports(): ResourceServer
    {
        $this->adminToken();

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

    private function path(ResourceServer $api): string
    {
        return '/api/v1/clients/' . self::TEST_M2M_CLIENT_ID . '/grants/' . $api->id->value;
    }

    /** An administrator's token for the Management API, from their sign-in to the dashboard. */
    private function person(): string
    {
        $value = 'person-token-client-grants';
        $tokens = $this->container()->get(AccessTokenRepository::class);
        if ($tokens->findByDigest(Digest::of($value)) !== null) {
            return $value;
        }
        $api = $this->managementApi();
        $user = $this->user();
        $this->container()->get(EnsureRole::class)('Administrator', 'All of it.', $api->identifier);
        $this->container()->get(AssignRole::class)('Administrator', self::TEST_USER_EMAIL);
        $clients = $this->container()->get(ClientRepository::class);
        if ($clients->find(ClientId::fromString(self::TEST_CLIENT_ID)) === null) {
            $this->publicClient();
        }
        $tokens->add(AccessToken::issueForUser(
            AccessTokenId::generate(new SeededRandomSource(crc32($value))),
            Digest::of($value),
            ClientId::fromString(self::TEST_CLIENT_ID),
            $user->id,
            Audience::fromString(self::MANAGEMENT_API),
            ScopeSet::fromString('read:client_grants update:client_grants'),
            new DateTimeImmutable(),
            3600,
            AuthenticationContext::reconstitute(new DateTimeImmutable('-1 minute'), [AuthenticationMethod::Password]),
        ));

        return $value;
    }

    /** A token the machine client holds on the Reports API now. */
    private function machineToken(): string
    {
        $response = $this->requestMachineToken(['audience' => self::REPORTS]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode(), (string) $response->getBody());
        $token = self::json($response)['access_token'];
        self::assertIsString($token);

        return $token;
    }

    private function isRevoked(string $token): bool
    {
        $stored = $this->container()->get(AccessTokenRepository::class)->findByDigest(Digest::of($token));
        self::assertNotNull($stored);

        return $stored->isRevoked();
    }

    /**
     * One detail of every audit event of a type on the machine client, oldest first.
     *
     * @return list<mixed>
     */
    private function auditDetails(AuditEventType $type, string $detail): array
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
        }, array_filter($rows, static function (array $row): bool {
            return str_contains((string) $row['details'], 'reports.example');
        })));
    }
}
