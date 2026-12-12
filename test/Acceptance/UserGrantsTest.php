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
use ClaviaTest\Support\TestEnvironment;
use ClaviaTest\Support\TestStorage;
use DateTimeImmutable;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * User grants (docs/design/user-grants.md §5): on an API that admits only granted applications, one without a
 * user grant is refused when it asks, before anyone signs in, and one asking beyond its grant is refused too.
 * A grant taken away or narrowed after the request is read again whenever a token is minted, from a code or a
 * refresh token.
 */
final class UserGrantsTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;

    private const string REPORTS_API = 'https://reports.test/api/';
    private const string ISSUER = 'https://auth.' . TestEnvironment::ROOT_DOMAIN;

    public function testOnAnApiThatAdmitsEveryApplicationAUserGrantChangesNothing(): void
    {
        $this->loggedIn();
        $client = $this->publicClient();
        $this->grantForPeople($client, $this->reportsApi(), 'reports:read');

        $response = $this->redeem('openid reports:read reports:write');

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode(), (string) $response->getBody());
        self::assertSame(['openid', 'reports:read', 'reports:write'], self::scopes($response));
    }

    // ── The request ────────────────────────────────────────────────────────────

    public function testAnApplicationWithoutAUserGrantIsRefusedBeforeAnyoneSignsIn(): void
    {
        // Nobody is signed in: the refusal comes instead of the sign-in page, not after it.
        $this->publicClient();
        $this->reportsApi(UserAccess::Granted);

        $response = $this->get('/oauth2/authorize', $this->authorizeParams(
            $this->makePkcePair()[1],
            ['scope' => 'openid reports:read', 'audience' => self::REPORTS_API],
        ));

        self::assertSame(StatusCodeInterface::STATUS_FOUND, $response->getStatusCode());
        self::assertStringStartsWith(self::TEST_REDIRECT_URI, $response->getHeaderLine('Location'));
        $query = self::locationQuery($response);
        self::assertSame('access_denied', $query['error']);
        self::assertSame('test-state-value', $query['state']);
        self::assertSame(self::ISSUER, $query['iss'] ?? null);
    }

    public function testAMachinesOwnGrantDoesNotLetItActForPeople(): void
    {
        $this->loggedIn();
        $client = $this->publicClient();
        $this->grantClient($client, $this->reportsApi(UserAccess::Granted), 'reports:read');

        self::assertSame('access_denied', $this->refusal('openid reports:read'));
    }

    public function testAskingBeyondTheUserGrantIsRefusedNamingWhat(): void
    {
        $this->loggedIn();
        $client = $this->publicClient();
        $this->grantForPeople($client, $this->reportsApi(UserAccess::Granted), 'reports:read');

        $response = $this->get('/oauth2/authorize', $this->authorizeParams(
            $this->makePkcePair()[1],
            ['scope' => 'openid reports:read reports:write', 'audience' => self::REPORTS_API],
        ));

        $query = self::locationQuery($response);
        self::assertSame('invalid_scope', $query['error']);
        self::assertStringContainsString('reports:write', $query['error_description'] ?? '');
        self::assertStringNotContainsString('openid', $query['error_description'] ?? '', 'OIDC scopes are not capped.');
    }

    public function testARequestNamingNoApiIsUntouched(): void
    {
        $this->loggedIn();
        $this->publicClient();
        $this->reportsApi(UserAccess::Granted);
        [$verifier, $challenge] = $this->makePkcePair();

        $code = $this->authorizeAndGetCode($challenge);

        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->post('/oauth2/token', $this->tokenRequest($code, $verifier))->getStatusCode(),
        );
    }

    public function testAPushedRequestIsRefusedAsTheAuthorizationEndpointWould(): void
    {
        $this->publicClient();
        $this->reportsApi(UserAccess::Granted);

        $response = $this->post('/oauth2/par', $this->authorizeParams(
            $this->makePkcePair()[1],
            ['scope' => 'openid reports:read', 'audience' => self::REPORTS_API],
        ));

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode());
        self::assertSame('access_denied', self::json($response)['error']);
    }

    // ── Minting ────────────────────────────────────────────────────────────────

    public function testAGrantRemovedAfterTheRequestYieldsNoToken(): void
    {
        $this->loggedIn();
        $client = $this->publicClient();
        $api = $this->reportsApi(UserAccess::Granted);
        $this->grantForPeople($client, $api, 'reports:read');
        [$verifier, $challenge] = $this->makePkcePair();
        $code = $this->authorizeAndGetCode(
            $challenge,
            ['scope' => 'openid reports:read', 'audience' => self::REPORTS_API],
        );

        $this->container()->get(ClientGrantRepository::class)->remove($client->id, $api->id, SubjectType::User);
        $response = $this->post('/oauth2/token', $this->tokenRequest($code, $verifier));

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode());
        self::assertSame('invalid_grant', self::json($response)['error']);
        self::assertSame(0, TestStorage::database()->fetchValue('SELECT count(*) FROM oauth2_access_tokens'));
    }

    public function testAGrantNarrowedAfterTheRequestNarrowsTheToken(): void
    {
        $this->loggedIn();
        $client = $this->publicClient();
        $api = $this->reportsApi(UserAccess::Granted);
        $this->grantForPeople($client, $api, 'reports:read reports:write');
        [$verifier, $challenge] = $this->makePkcePair();
        $code = $this->authorizeAndGetCode(
            $challenge,
            ['scope' => 'openid reports:read reports:write', 'audience' => self::REPORTS_API],
        );

        $this->grantForPeople($client, $api, 'reports:read');
        $response = $this->post('/oauth2/token', $this->tokenRequest($code, $verifier));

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

    /** The error the authorization endpoint sends back for `$scope` on the reports API. */
    private function refusal(string $scope): ?string
    {
        $response = $this->get('/oauth2/authorize', $this->authorizeParams(
            $this->makePkcePair()[1],
            ['scope' => $scope, 'audience' => self::REPORTS_API],
        ));

        return self::locationQuery($response)['error'] ?? null;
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
