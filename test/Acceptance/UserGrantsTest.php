<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Domain\Client\Client;
use Clavia\Domain\ResourceServer\ClientGrant;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\ResourceServer\SubjectType;
use Clavia\Domain\ResourceServer\UserAccess;
use Clavia\Domain\Shared\ScopeSet;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\TestStorage;
use DateTimeImmutable;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * User grants when a person's token is minted (docs/design/user-grants.md §5.2): on an API that admits only
 * granted applications, a code or a refresh token yields nothing to an application without a user grant, and
 * no more than its grant to one with.
 */
final class UserGrantsTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;

    private const string REPORTS_API = 'https://reports.test/api/';

    public function testOnAnApiThatAdmitsEveryApplicationAUserGrantChangesNothing(): void
    {
        $this->loggedIn();
        $client = $this->publicClient();
        $this->grantForPeople($client, $this->reportsApi(), 'reports:read');

        $response = $this->redeem('openid reports:read reports:write');

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode(), (string) $response->getBody());
        self::assertSame(['openid', 'reports:read', 'reports:write'], self::scopes($response));
    }

    public function testAnApplicationWithoutAUserGrantGetsNothingOnAGrantedApi(): void
    {
        $this->loggedIn();
        $this->publicClient();
        $this->reportsApi(UserAccess::Granted);

        $response = $this->redeem('openid reports:read');

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode());
        self::assertSame('invalid_grant', self::json($response)['error']);
        self::assertSame(0, TestStorage::database()->fetchValue('SELECT count(*) FROM oauth2_access_tokens'));
    }

    public function testAMachinesOwnGrantDoesNotLetItActForPeople(): void
    {
        $this->loggedIn();
        $client = $this->publicClient();
        $this->grantClient($client, $this->reportsApi(UserAccess::Granted), 'reports:read');

        $response = $this->redeem('openid reports:read');

        self::assertSame('invalid_grant', self::json($response)['error']);
    }

    public function testTheTokenCarriesNoMoreThanTheUserGrant(): void
    {
        $this->loggedIn();
        $client = $this->publicClient();
        $this->grantForPeople($client, $this->reportsApi(UserAccess::Granted), 'reports:read');

        $response = $this->redeem('openid reports:read reports:write');

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode(), (string) $response->getBody());
        self::assertSame(['openid', 'reports:read'], self::scopes($response), 'OpenID Connect scopes are not capped.');
    }

    public function testARefreshNarrowsWithTheGrantAndStopsWithIt(): void
    {
        $this->loggedIn();
        $client = $this->refreshingClient();
        $api = $this->reportsApi(UserAccess::Granted);
        $this->grantForPeople($client, $api, 'reports:read reports:write');
        $redeemed = $this->redeem('openid reports:read reports:write');
        self::assertSame(['openid', 'reports:read', 'reports:write'], self::scopes($redeemed));
        $first = self::json($redeemed);

        $this->grantForPeople($client, $api, 'reports:read');
        $narrowed = $this->refresh((string) $first['refresh_token']);
        self::assertSame(StatusCodeInterface::STATUS_OK, $narrowed->getStatusCode(), (string) $narrowed->getBody());
        self::assertSame(['openid', 'reports:read'], self::scopes($narrowed));

        $this->container()->get(ClientGrantRepository::class)->remove($client->id, $api->id, SubjectType::User);
        $stopped = $this->refresh((string) self::json($narrowed)['refresh_token']);
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $stopped->getStatusCode());
        self::assertSame('invalid_grant', self::json($stopped)['error']);
    }

    public function testAUserGrantDoesNotLetAMachineIn(): void
    {
        $this->grantForPeople($this->m2mClient(), $this->reportsApi(UserAccess::Granted), 'reports:read');

        $response = $this->requestMachineToken(['audience' => self::REPORTS_API]);

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode());
        self::assertSame('access_denied', self::json($response)['error']);
    }

    private function reportsApi(UserAccess $access = UserAccess::All): ResourceServer
    {
        $api = $this->anApi(self::REPORTS_API, ['reports:read', 'reports:write'])->withUserAccess($access);
        $this->container()->get(ResourceServerRepository::class)->save($api);

        return $api;
    }

    private function grantForPeople(Client $client, ResourceServer $api, string $scopes): void
    {
        $this->container()->get(ClientGrantRepository::class)->save(ClientGrant::grant(
            $client->id,
            $api,
            ScopeSet::fromString($scopes),
            new DateTimeImmutable(),
            SubjectType::User,
        ));
    }

    /** Authorize `$scope` on the reports API and redeem the code. */
    private function redeem(string $scope): ResponseInterface
    {
        [$verifier, $challenge] = $this->makePkcePair();
        $code = $this->authorizeAndGetCode($challenge, ['scope' => $scope, 'audience' => self::REPORTS_API]);

        return $this->post('/oauth2/token', $this->tokenRequest($code, $verifier));
    }

    private function refresh(string $refreshToken): ResponseInterface
    {
        return $this->post('/oauth2/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::TEST_CLIENT_ID,
            'refresh_token' => $refreshToken,
        ]);
    }

    /**
     * @return list<string>
     */
    private static function scopes(ResponseInterface $response): array
    {
        $scopes = explode(' ', (string) self::json($response)['scope']);
        sort($scopes);

        return $scopes;
    }
}
