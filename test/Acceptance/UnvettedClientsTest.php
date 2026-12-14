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
use Clavia\Domain\Client\Registration\ClientRegistration;
use Clavia\Domain\Client\Registration\ClientRegistrationRepository;
use Clavia\Domain\Client\Registration\RegistrationAccess;
use Clavia\Domain\Client\ResponseType;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Connection\ConnectionRepository;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\Url;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\LoginFixtures;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use DateTimeImmutable;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * Applications nobody vetted (docs/design/open-client-registration.md, slice 1): a client whose
 * registration is marked open, as `CLAVIA_CLIENT_REGISTRATION=open` will make them. It reaches only the
 * APIs that accept it, checked again at every token; its own words never reach a sign-in page; and the
 * consent screen says nobody checked it and where the browser goes.
 */
final class UnvettedClientsTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use LoginFixtures;
    use MachineFixtures;
    use ManagementFixtures;

    private const string NOTES = 'tpc_notes-sync';

    private const string NAME = 'Notes Sync';

    private const string REDIRECT = 'https://notes.example/callback';

    private const string API = 'https://notes.example/api/';

    // ── Which APIs ──────────────────────────────────────────────────────────────

    public function testAnApiThatDoesNotAcceptItIsRefusedBeforeAnybodySignsIn(): void
    {
        $this->unvettedClient();
        $this->notesApi(accepts: false);

        $response = $this->authorize(['audience' => self::API, 'scope' => 'openid notes:read']);

        self::assertSame(StatusCodeInterface::STATUS_FOUND, $response->getStatusCode());
        self::assertStringStartsWith(self::REDIRECT . '?', $response->getHeaderLine('Location'));
        self::assertSame('access_denied', self::locationQuery($response)['error'] ?? null);
    }

    public function testAnApiThatAcceptsItGivesItTokensUntilItStops(): void
    {
        $this->unvettedClient();
        $api = $this->notesApi(accepts: true);
        $this->user();
        $this->submitLogin();
        [$verifier, $challenge] = $this->makePkcePair();
        $code = $this->consentedCode($challenge, ['audience' => self::API, 'scope' => 'openid notes:read']);
        $tokens = self::json($this->post('/oauth2/token', $this->tokenRequest($code, $verifier, [
            'client_id' => self::NOTES,
            'redirect_uri' => self::REDIRECT,
        ])));
        $refresh = $tokens['refresh_token'] ?? null;
        self::assertIsString($refresh);

        // The API takes it back: the next refresh is refused, and spends nothing.
        $this->container()->get(ResourceServerRepository::class)->save($api->acceptingOpenlyRegisteredClients(false));
        $refused = $this->post('/oauth2/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::NOTES,
            'refresh_token' => $refresh,
        ]);

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $refused->getStatusCode());
        self::assertSame('invalid_grant', self::json($refused)['error'] ?? null);
    }

    public function testACodeForAnApiThatStoppedAcceptingItIsRefused(): void
    {
        $this->unvettedClient();
        $api = $this->notesApi(accepts: true);
        $this->user();
        $this->submitLogin();
        [$verifier, $challenge] = $this->makePkcePair();
        $code = $this->consentedCode($challenge, ['audience' => self::API, 'scope' => 'openid notes:read']);
        $this->container()->get(ResourceServerRepository::class)->save($api->acceptingOpenlyRegisteredClients(false));

        $refused = $this->post('/oauth2/token', $this->tokenRequest($code, $verifier, [
            'client_id' => self::NOTES,
            'redirect_uri' => self::REDIRECT,
        ]));

        self::assertSame('invalid_grant', self::json($refused)['error'] ?? null);
    }

    public function testAVettedApplicationIsNotConcerned(): void
    {
        $this->unvettedClient(RegistrationAccess::Protected);
        $this->notesApi(accepts: false);
        $this->user();
        $this->submitLogin();

        $response = $this->authorize(['audience' => self::API, 'scope' => 'openid notes:read']);

        self::assertStringStartsWith('/auth/consent?state=', $response->getHeaderLine('Location'));
    }

    // ── What people are shown ───────────────────────────────────────────────────

    public function testItsNameNeverReachesASignInPage(): void
    {
        $this->unvettedClient();
        $this->user();

        $login = $this->authorize();
        $page = $this->get($login->getHeaderLine('Location'));

        self::assertSame(StatusCodeInterface::STATUS_OK, $page->getStatusCode(), (string) $page->getBody());
        self::assertStringNotContainsString(self::NAME, (string) $page->getBody());
    }

    public function testTheConsentScreenSaysNobodyCheckedItAndWhereTheBrowserGoes(): void
    {
        $this->unvettedClient();
        $this->user();
        $this->submitLogin();

        $page = $this->get($this->authorize()->getHeaderLine('Location'));

        $body = html_entity_decode((string) $page->getBody(), ENT_QUOTES | ENT_HTML5);
        self::assertStringContainsString('<p class="notice-title">Nobody has checked this application</p>', $body);
        self::assertStringContainsString('“' . self::NAME . '” is the name it gave itself', $body);
        self::assertStringContainsString('<strong>notes.example', $body);
        // Neither button has the focus, nor looks like the one to press: Enter does not decide for the person.
        self::assertStringNotContainsString('autofocus', $body);
        self::assertStringContainsString(
            '<button type="submit" name="decision" value="allow" class="secondary">',
            $body,
        );
    }

    public function testAVettedApplicationsConsentScreenIsUnchanged(): void
    {
        $this->unvettedClient(RegistrationAccess::Protected);
        $this->user();
        $this->submitLogin();

        $page = $this->get($this->authorize()->getHeaderLine('Location'));

        self::assertStringNotContainsString('Nobody has checked', (string) $page->getBody());
        self::assertStringContainsString('autofocus', (string) $page->getBody());
    }

    // ── The Management API ──────────────────────────────────────────────────────

    public function testOperatorsOpenAnApiToItButNeverASystemApi(): void
    {
        $this->adminToken();
        $created = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/resource-servers', [
            'identifier' => self::API,
            'allow_openly_registered_clients' => true,
        ]);
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $created->getStatusCode(), (string) $created->getBody());
        self::assertTrue(self::document($created)['allow_openly_registered_clients']);

        $system = $this->managementApi();
        $refused = $this->api(
            RequestMethodInterface::METHOD_PATCH,
            '/api/v1/resource-servers/' . $system->id->value,
            ['allow_openly_registered_clients' => true],
        );

        self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $refused->getStatusCode(), (string) $refused->getBody());
    }

    // ── What the tests above are made of ────────────────────────────────────────

    /** A third-party application that registered itself, openly unless told otherwise. */
    private function unvettedClient(RegistrationAccess $access = RegistrationAccess::Open): void
    {
        $this->container()->get(ClientRepository::class)->save(Client::register(
            ClientId::fromString(self::NOTES),
            self::NAME,
            ClientType::Public,
            ClientAuthMethod::None,
            null,
            [Url::fromString(self::REDIRECT)],
            [GrantType::AuthorizationCode, GrantType::RefreshToken],
            [ResponseType::Code],
            new DateTimeImmutable(),
        ));
        // A third-party application signs people in through the connections opened to strangers.
        $connections = $this->container()->get(ConnectionRepository::class);
        $pool = $connections->find(ConnectionName::defaultPool());
        self::assertNotNull($pool);
        $connections->save($pool->switched(null, true, null));
        $this->container()->get(ClientRegistrationRepository::class)->add(new ClientRegistration(
            ClientId::fromString(self::NOTES),
            Digest::of('a registration access token'),
            null,
            new DateTimeImmutable(),
            access: $access,
        ));
    }

    private function notesApi(bool $accepts): ResourceServer
    {
        $api = $this->anApi(self::API, ['notes:read'])->acceptingOpenlyRegisteredClients($accepts);
        $this->container()->get(ResourceServerRepository::class)->save($api);

        return $api;
    }

    /**
     * @param array<string, string|null> $overrides
     */
    private function authorize(array $overrides = [], ?string $challenge = null): ResponseInterface
    {
        return $this->get('/oauth2/authorize', $this->authorizeParams(
            $challenge ?? $this->makePkcePair()[1],
            ['client_id' => self::NOTES, 'redirect_uri' => self::REDIRECT] + $overrides,
        ));
    }

    /**
     * The person allows the request on the consent screen, and the code comes back.
     *
     * @param array<string, string|null> $overrides
     */
    private function consentedCode(string $challenge, array $overrides): string
    {
        $asked = $this->authorize($overrides, $challenge);
        self::assertStringStartsWith('/auth/consent?state=', $asked->getHeaderLine('Location'));
        $state = self::locationQuery($asked)['state'] ?? '';
        $page = $this->get('/auth/consent', ['state' => $state]);
        $allowed = $this->post('/auth/consent', [
            'csrf_token' => self::csrfTokenFrom($page),
            'state' => $state,
            'decision' => 'allow',
        ]);

        return $this->extractCode($this->get($allowed->getHeaderLine('Location')));
    }
}
