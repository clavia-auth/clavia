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
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\ClientType;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\ResourceServer\AccessTokenFormat;
use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationMetadata;
use Clavia\Domain\Organization\OrganizationName;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Organization\OrganizationUsage;
use Clavia\Domain\Rbac\GrantedPermission;
use Clavia\Domain\Rbac\Role;
use Clavia\Domain\Rbac\RoleId;
use Clavia\Domain\Rbac\RoleRepository;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Scope;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Clients;
use ClaviaTest\Support\LoginFixtures;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\OidcFixtures;
use ClaviaTest\Support\TestStorage;
use DateTimeImmutable;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * Authorizing for an organisation (docs/design/multi-tenancy-organisations.md §5.1), step by step: the parameter and
 * the client's `organization_usage`, membership, the picker, roles counted within the organisation, consent, the
 * claims in every token and at introspection and userinfo, and a refresh after leaving.
 */
final class OrganizationAuthorizationTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use OidcFixtures;
    use LoginFixtures;

    private const string INITECH = 'org_initech000000000';
    private const string GLOBEX = 'org_globex0000000000';
    private const string UMBRELLA = 'org_umbrella00000000';
    private const string DEVICE_CLIENT_ID = 'lobby-tv';

    /** `deny`, the default: the parameter is refused, and everything else is as it was. */
    public function testAClientThatDeniesOrganizationsIsUnchanged(): void
    {
        $user = $this->loggedIn();
        $this->refreshingClient();
        $this->organizations($user->id);
        [$verifier, $challenge] = $this->makePkcePair();

        $refused = $this->get('/oauth2/authorize', $this->authorizeParams($challenge, ['organization' => 'initech']));

        self::assertSame('invalid_request', self::locationQuery($refused)['error'] ?? null);
        self::assertSame('test-state-value', self::locationQuery($refused)['state'] ?? null);
        $tokens = $this->tokens($this->authorizeAndGetCode($challenge), $verifier);
        $idToken = $this->verifiedIdToken($tokens['id_token'] ?? null)['claims'];
        self::assertArrayNotHasKey('org_id', $idToken);
        self::assertArrayNotHasKey('org_name', $idToken);
        self::assertNull(TestStorage::database()->fetchValue('SELECT organization_id FROM oauth2_access_tokens'));
    }

    /** Step 1: by its id or its name; one nobody has is `invalid_request`, redirected. */
    public function testARequestNamesAnOrganizationByIdOrByName(): void
    {
        $user = $this->loggedIn();
        $this->client(OrganizationUsage::Allow);
        $this->organizations($user->id);

        foreach ([self::INITECH, 'initech'] as $named) {
            [$verifier, $challenge] = $this->makePkcePair();
            $tokens = $this->tokens($this->authorizeAndGetCode($challenge, ['organization' => $named]), $verifier);

            $claims = $this->verifiedIdToken($tokens['id_token'] ?? null)['claims'];
            self::assertSame(self::INITECH, $claims['org_id'] ?? null, $named);
            self::assertSame('initech', $claims['org_name'] ?? null);
        }
        [, $challenge] = $this->makePkcePair();
        $unknown = $this->get('/oauth2/authorize', $this->authorizeParams($challenge, ['organization' => 'nobody']));
        self::assertSame('invalid_request', self::locationQuery($unknown)['error'] ?? null);
        // `allow`: a request naming none is for none.
        [$verifier, $challenge] = $this->makePkcePair();
        $none = $this->tokens($this->authorizeAndGetCode($challenge), $verifier);
        self::assertArrayNotHasKey('org_id', $this->verifiedIdToken($none['id_token'] ?? null)['claims']);
    }

    /** Step 3: only a member is answered for an organisation. */
    public function testSomebodyNotAMemberIsDenied(): void
    {
        $user = $this->loggedIn();
        $this->client(OrganizationUsage::Allow);
        $this->organizations($user->id);
        [, $challenge] = $this->makePkcePair();

        $refused = $this->get('/oauth2/authorize', $this->authorizeParams($challenge, ['organization' => 'umbrella']));

        self::assertSame(StatusCodeInterface::STATUS_FOUND, $refused->getStatusCode());
        self::assertSame('access_denied', self::locationQuery($refused)['error'] ?? null);
        self::assertSame(0, TestStorage::database()->fetchValue('SELECT count(*) FROM oauth2_authorization_codes'));
    }

    /**
     * Step 3: an application requiring an organisation, a request naming none: the person chooses among theirs, and
     * the request goes on for the one chosen.
     */
    public function testRequiredThePersonChoosesAmongTheirsAndTheRequestGoesOn(): void
    {
        $user = $this->loggedIn();
        $this->client(OrganizationUsage::Require);
        $this->organizations($user->id);
        [$verifier, $challenge] = $this->makePkcePair();

        $sent = $this->get('/oauth2/authorize', $this->authorizeParams($challenge));

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $sent->getStatusCode(), (string) $sent->getBody());
        self::assertStringStartsWith('/auth/organization?state=', $sent->getHeaderLine('Location'));
        self::assertStringNotContainsString('code_challenge', $sent->getHeaderLine('Location'));
        $state = self::locationQuery($sent)['state'] ?? '';
        $page = $this->get('/auth/organization', ['state' => $state]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $page->getStatusCode(), (string) $page->getBody());
        $body = (string) $page->getBody();
        self::assertStringContainsString('Initech', $body);
        self::assertStringContainsString('Globex', $body);
        self::assertStringNotContainsString('Umbrella', $body, 'Only theirs.');

        $notTheirs = $this->choose($page, $state, self::UMBRELLA);
        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $notTheirs->getStatusCode());
        $chosen = $this->choose($page, $state, self::GLOBEX);

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $chosen->getStatusCode(), (string) $chosen->getBody());
        $resumeAt = $chosen->getHeaderLine('Location');
        self::assertStringStartsWith('/oauth2/authorize?client_id=', $resumeAt);
        self::assertStringContainsString('request_uri=', $resumeAt, 'By reference: the request never in the URL.');
        $tokens = $this->tokens($this->extractCode($this->get($resumeAt)), $verifier);
        $claims = $this->verifiedIdToken($tokens['id_token'] ?? null)['claims'];
        self::assertSame(self::GLOBEX, $claims['org_id'] ?? null);
        self::assertSame(
            StatusCodeInterface::STATUS_BAD_REQUEST,
            $this->choose($page, $state, self::INITECH)->getStatusCode(),
            'The choice is made once.',
        );
    }

    /** A pushed request waits for the choice as it came, and the choice is written into it. */
    public function testRequiredAPushedRequestGoesOnPushed(): void
    {
        $user = $this->loggedIn();
        $this->client(OrganizationUsage::Require);
        $this->organizations($user->id);
        [$verifier, $challenge] = $this->makePkcePair();
        $pushed = $this->post('/oauth2/par', $this->authorizeParams($challenge));
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $pushed->getStatusCode(), (string) $pushed->getBody());
        $requestUri = self::json($pushed)['request_uri'] ?? null;
        self::assertIsString($requestUri);

        $sent = $this->get('/oauth2/authorize', ['client_id' => self::TEST_CLIENT_ID, 'request_uri' => $requestUri]);
        $state = self::locationQuery($sent)['state'] ?? '';
        $chosen = $this->choose($this->get('/auth/organization', ['state' => $state]), $state, self::INITECH);
        $tokens = $this->tokens($this->extractCode($this->get($chosen->getHeaderLine('Location'))), $verifier);

        $claims = $this->verifiedIdToken($tokens['id_token'] ?? null)['claims'];
        self::assertSame(self::INITECH, $claims['org_id'] ?? null);
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $this->get('/oauth2/authorize', [
            'client_id' => self::TEST_CLIENT_ID,
            'request_uri' => $requestUri,
        ])->getStatusCode(), 'The handle it came under is spent.');
    }

    /** Step 3: nobody to choose for, or nothing may be shown. */
    public function testRequiredWithoutOrganizationsOrPromptNoneIsRefused(): void
    {
        $user = $this->loggedIn();
        $this->client(OrganizationUsage::Require);
        [, $challenge] = $this->makePkcePair();

        $none = $this->get('/oauth2/authorize', $this->authorizeParams($challenge));
        self::assertSame('access_denied', self::locationQuery($none)['error'] ?? null, 'They belong to none.');

        $this->organizations($user->id);
        $silent = $this->get('/oauth2/authorize', $this->authorizeParams($challenge, ['prompt' => 'none']));
        self::assertSame('interaction_required', self::locationQuery($silent)['error'] ?? null);
    }

    /**
     * Steps 4 and 5: roles counted with those given within the organisation; the code, then every token, names it; so
     * do introspection and userinfo, while the person is a member.
     */
    public function testRolesAndEveryTokenAreTheOrganizations(): void
    {
        $user = $this->loggedIn();
        $this->client(OrganizationUsage::Allow);
        $this->organizations($user->id);
        $api = $this->rolesApi();
        $this->roleWithin(self::INITECH, $user->id, $api);

        [, $challenge] = $this->makePkcePair();
        $elsewhere = $this->get('/oauth2/authorize', $this->authorizeParams($challenge, [
            'scope' => 'openid api:read',
            'audience' => self::TEST_M2M_AUDIENCE,
        ]));
        self::assertSame(
            'access_denied',
            self::locationQuery($elsewhere)['error'] ?? null,
            'Outside Initech they hold nothing on the API.',
        );

        [$verifier, $challenge] = $this->makePkcePair();
        $tokens = $this->tokens($this->authorizeAndGetCode($challenge, [
            'scope' => 'openid api:read',
            'audience' => self::TEST_M2M_AUDIENCE,
            'organization' => 'initech',
        ]), $verifier);

        $access = $this->verifiedJwt($tokens['access_token'])['claims'];
        self::assertSame(self::INITECH, $access['org_id'] ?? null);
        self::assertSame('initech', $access['org_name'] ?? null);
        self::assertSame('openid api:read', $access['scope'] ?? null);
        $introspected = self::json($this->introspect($tokens['access_token']));
        self::assertTrue($introspected['active']);
        self::assertSame(self::INITECH, $introspected['org_id'] ?? null);
        self::assertSame('initech', $introspected['org_name'] ?? null);
        $userinfo = self::json($this->userinfo($tokens['access_token']));
        self::assertSame(self::INITECH, $userinfo['org_id'] ?? null);
        self::assertSame('initech', $userinfo['org_name'] ?? null);

        // Rule 3 of §7: asked again at every call. A JWT an API checks alone stays good until it expires.
        $this->container()->get(OrganizationRepository::class)->removeMember(
            OrganizationId::fromString(self::INITECH),
            $user->id,
        );
        self::assertSame(['active' => false], self::json($this->introspect($tokens['access_token'])));
        self::assertSame(
            StatusCodeInterface::STATUS_UNAUTHORIZED,
            $this->userinfo($tokens['access_token'])->getStatusCode(),
        );
    }

    /**
     * The tenant's own APIs answer for the whole tenant: a role given within an organisation must never count towards
     * them, so no request for one is for an organisation, an application requiring one included.
     */
    public function testNoOrganizationIsNamedForASystemApi(): void
    {
        $user = $this->loggedIn();
        $this->client(OrganizationUsage::Allow);
        $this->organizations($user->id);
        $api = $this->machineApi();
        $system = $api->asSystem('Machine API', $api->permissions);
        $this->container()->get(ResourceServerRepository::class)->save($system);
        $this->roleWithin(self::INITECH, $user->id, $system);
        $asked = ['scope' => 'openid api:read', 'audience' => self::TEST_M2M_AUDIENCE];
        [, $challenge] = $this->makePkcePair();

        $named = $this->get('/oauth2/authorize', $this->authorizeParams($challenge, $asked + [
            'organization' => 'initech',
        ]));
        self::assertSame('invalid_request', self::locationQuery($named)['error'] ?? null);

        $this->client(OrganizationUsage::Require);
        $required = $this->get('/oauth2/authorize', $this->authorizeParams($challenge, $asked));
        self::assertSame('invalid_request', self::locationQuery($required)['error'] ?? null, 'Before any picker.');
        self::assertSame(0, TestStorage::database()->fetchValue('SELECT count(*) FROM oauth2_authorization_codes'));
    }

    /** Step 6: a refresh asks again, and one refused spends nothing. */
    public function testARefreshAfterLeavingIsRefusedAndSpendsNothing(): void
    {
        $user = $this->loggedIn();
        $this->client(OrganizationUsage::Allow);
        $this->organizations($user->id);
        [$verifier, $challenge] = $this->makePkcePair();
        $tokens = $this->tokens($this->authorizeAndGetCode($challenge, ['organization' => 'initech']), $verifier);
        $refresh = $tokens['refresh_token'] ?? null;
        self::assertIsString($refresh);
        $organizations = $this->container()->get(OrganizationRepository::class);
        $initech = OrganizationId::fromString(self::INITECH);
        $organizations->removeMember($initech, $user->id);

        $refused = $this->refresh($refresh);

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $refused->getStatusCode());
        self::assertSame('invalid_grant', self::json($refused)['error'] ?? null);
        $organizations->addMember($initech, $user->id, new DateTimeImmutable());
        $again = $this->refresh($refresh);
        self::assertSame(StatusCodeInterface::STATUS_OK, $again->getStatusCode(), 'Refused, nothing was spent.');
        self::assertSame(
            self::INITECH,
            TestStorage::database()->fetchValue(
                'SELECT organization_id FROM oauth2_refresh_tokens WHERE used_at IS NULL AND revoked_at IS NULL',
            ),
            'The family keeps it.',
        );
    }

    /** Step 4: consent is given for the organisation, and one given elsewhere does not cover it. */
    public function testConsentIsGivenForTheOrganization(): void
    {
        $user = $this->loggedIn();
        $this->client(OrganizationUsage::Allow);
        $this->organizations($user->id);
        [, $challenge] = $this->makePkcePair();

        $asked = $this->get('/oauth2/authorize', $this->authorizeParams($challenge, [
            'organization' => 'globex',
            'prompt' => 'consent',
        ]));
        self::assertStringStartsWith('/auth/consent?state=', $asked->getHeaderLine('Location'));
        $state = self::locationQuery($asked)['state'] ?? '';
        $screen = $this->get('/auth/consent', ['state' => $state]);
        self::assertStringContainsString('Globex', (string) $screen->getBody(), 'It says within which.');
        $allowed = $this->post('/auth/consent', [
            'csrf_token' => self::csrfTokenFrom($screen),
            'state' => $state,
            'decision' => 'allow',
        ]);

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $allowed->getStatusCode());
        self::assertSame(
            self::GLOBEX,
            TestStorage::database()->fetchValue('SELECT organization_id FROM user_consents'),
        );
    }

    /** At the device endpoint too, and the approval page lets the person allow or refuse, never choose. */
    public function testADeviceNamesItsOrganizationAndOnlyAMemberApprovesIt(): void
    {
        $user = $this->loggedIn();
        $this->container()->get(ClientRepository::class)->save(Client::register(
            ClientId::fromString(self::DEVICE_CLIENT_ID),
            'Lobby TV',
            ClientType::Public,
            ClientAuthMethod::None,
            null,
            [],
            [GrantType::DeviceCode],
            [],
            new DateTimeImmutable(),
            [],
            Clients::builtInConnections(self::DEVICE_CLIENT_ID),
            organizationUsage: OrganizationUsage::Require,
        ));
        $this->organizations($user->id);

        $unnamed = $this->post('/oauth2/device/code', ['client_id' => self::DEVICE_CLIENT_ID, 'scope' => 'openid']);
        self::assertSame('invalid_request', self::json($unnamed)['error'] ?? null);

        $theirs = $this->deviceCodes('initech');
        $page = $this->get('/auth/device', ['user_code' => $theirs['user_code']]);
        self::assertStringContainsString('Initech', (string) $page->getBody());
        $this->post('/auth/device', [
            'csrf_token' => self::csrfTokenFrom($page),
            'user_code' => $theirs['user_code'],
            'decision' => 'allow',
        ]);
        $issued = $this->post('/oauth2/token', [
            'grant_type' => 'urn:ietf:params:oauth:grant-type:device_code',
            'device_code' => $theirs['device_code'],
            'client_id' => self::DEVICE_CLIENT_ID,
        ]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $issued->getStatusCode(), (string) $issued->getBody());
        $idToken = $this->verifiedIdToken(self::json($issued)['id_token'] ?? null);
        self::assertSame(self::INITECH, $idToken['claims']['org_id'] ?? null);

        $notTheirs = $this->deviceCodes('umbrella');
        $page = $this->get('/auth/device', ['user_code' => $notTheirs['user_code']]);
        $refused = $this->post('/auth/device', [
            'csrf_token' => self::csrfTokenFrom($page),
            'user_code' => $notTheirs['user_code'],
            'decision' => 'allow',
        ]);
        self::assertStringContainsString('not a member', (string) $refused->getBody());
    }

    /** Initech and Globex, of which the person is a member, and Umbrella, of which they are not. */
    private function organizations(UserId $member): void
    {
        $organizations = $this->container()->get(OrganizationRepository::class);
        foreach ([self::INITECH => 'initech', self::GLOBEX => 'globex', self::UMBRELLA => 'umbrella'] as $id => $name) {
            $organizations->save(Organization::define(
                OrganizationId::fromString($id),
                OrganizationName::fromString($name),
                ucfirst($name),
                OrganizationMetadata::empty(),
                new DateTimeImmutable(),
            ));
            if ($name !== 'umbrella') {
                $organizations->addMember(OrganizationId::fromString($id), $member, new DateTimeImmutable());
            }
        }
    }

    /** The public test client, refreshing, its requests naming an organisation as `$usage` says. */
    private function client(OrganizationUsage $usage): void
    {
        $this->container()->get(ClientRepository::class)->save(
            $this->refreshingClient()->withOrganizationUsage($usage),
        );
    }

    /** The machine API, issuing JWTs and enforcing roles. */
    private function rolesApi(): ResourceServer
    {
        $api = $this->machineApi()->issuingAccessTokensAs(AccessTokenFormat::Jwt)->enforcingPolicies(true);
        $this->container()->get(ResourceServerRepository::class)->save($api);

        return $api;
    }

    /** A role granting `api:read`, given to the person within one organisation alone. */
    private function roleWithin(string $organization, UserId $member, ResourceServer $api): void
    {
        $roles = $this->container()->get(RoleRepository::class);
        $role = Role::define(
            RoleId::fromString('rol_readerreaderread'),
            'Reader',
            '',
            [new GrantedPermission($api->id, Scope::fromString('api:read'))],
            new DateTimeImmutable(),
        );
        $roles->save($role);
        $roles->assignIn(OrganizationId::fromString($organization), $role->id, $member, new DateTimeImmutable());
    }

    /** Press the picker's button for `$organization`, with the page's CSRF token. */
    private function choose(ResponseInterface $page, string $state, string $organization): ResponseInterface
    {
        return $this->post('/auth/organization', [
            'csrf_token' => self::csrfTokenFrom($page),
            'state' => $state,
            'organization' => $organization,
        ]);
    }

    /** @return array{access_token: string, id_token: mixed, refresh_token: mixed} */
    private function tokens(string $code, string $verifier): array
    {
        $response = $this->post('/oauth2/token', $this->tokenRequest($code, $verifier));
        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode(), (string) $response->getBody());
        $tokens = self::json($response);
        self::assertIsString($tokens['access_token']);

        return [
            'access_token' => $tokens['access_token'],
            'id_token' => $tokens['id_token'] ?? null,
            'refresh_token' => $tokens['refresh_token'] ?? null,
        ];
    }

    private function refresh(string $refreshToken): ResponseInterface
    {
        return $this->post('/oauth2/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::TEST_CLIENT_ID,
            'refresh_token' => $refreshToken,
        ]);
    }

    /** @return array{device_code: string, user_code: string} */
    private function deviceCodes(string $organization): array
    {
        $response = $this->post('/oauth2/device/code', [
            'client_id' => self::DEVICE_CLIENT_ID,
            'scope' => 'openid',
            'organization' => $organization,
        ]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode(), (string) $response->getBody());
        $codes = self::json($response);
        self::assertIsString($codes['device_code']);
        self::assertIsString($codes['user_code']);

        return ['device_code' => $codes['device_code'], 'user_code' => $codes['user_code']];
    }

    private function introspect(string $token): ResponseInterface
    {
        return $this->post(
            '/oauth2/introspect',
            ['token' => $token],
            basicAuth: [self::TEST_M2M_CLIENT_ID, self::TEST_M2M_SECRET],
        );
    }

    private function userinfo(string $accessToken): ResponseInterface
    {
        return $this->request(
            RequestMethodInterface::METHOD_GET,
            '/oidc/userinfo',
            ['Authorization' => 'Bearer ' . $accessToken],
        );
    }
}
