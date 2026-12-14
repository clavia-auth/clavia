<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Application\Port\MailOutbox;
use Clavia\Application\Port\PasskeyVerifier;
use Clavia\Domain\Authentication\Mfa\RecoveryCode;
use Clavia\Domain\Authentication\Mfa\RecoveryCodeRepository;
use Clavia\Domain\Authentication\Mfa\Totp;
use Clavia\Domain\Authentication\Mfa\TotpSecret;
use Clavia\Domain\Authentication\MfaPolicy;
use Clavia\Domain\Authentication\Passkey\CoseAlgorithm;
use Clavia\Domain\Authentication\Passkey\Passkey;
use Clavia\Domain\Authentication\Passkey\PasskeyId;
use Clavia\Domain\Authentication\Passkey\PasskeyName;
use Clavia\Domain\Authentication\Passkey\PasskeyRepository;
use Clavia\Domain\Authentication\Passkey\RelyingParty;
use Clavia\Domain\Authentication\Passkey\WebAuthnChallenge;
use Clavia\Domain\Authentication\Passkey\WebAuthnPurpose;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\ClientType;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Identity\User;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Base64Url;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\RandomSource;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\LoginFixtures;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\OidcFixtures;
use ClaviaTest\Support\SoftwareAuthenticator;
use DateTimeImmutable;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * The `phishing_resistant` MFA policy on applications and APIs (docs/design/passkey-policies.md,
 * slices 1 and 2): the `phr` level as a floor. Somebody who holds a passkey steps up with it, and
 * nothing else answers, a recovery code least of all. Somebody who holds none makes one on the
 * way: after the factor they do hold, from a verified address when they hold nothing, or to
 * replace one they lost. Anybody else is refused.
 */
final class PasskeyPolicyTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use LoginFixtures;
    use MachineFixtures;
    use ManagementFixtures;
    use OidcFixtures;

    private const string SESSION_COOKIE = 'clavia_session';

    private const string RECOVERY_CODE = 'abcd-efgh-jkmn';

    private FrozenClock $clock;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->clock = $this->freezeClock();
    }

    // ── The Management API ──────────────────────────────────────────────────────

    public function testOperatorsSetThePolicyOnApplicationsAndApis(): void
    {
        $this->adminToken();

        $client = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/clients', [
            'name' => 'Vault',
            'redirect_uris' => ['https://vault.test/cb'],
            'grant_types' => ['authorization_code'],
            'response_types' => ['code'],
            'mfa_policy' => 'phishing_resistant',
        ]);
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $client->getStatusCode(), (string) $client->getBody());
        self::assertSame('phishing_resistant', self::document($client)['mfa_policy']);
        $path = '/api/v1/clients/' . rawurlencode((string) self::document($client)['client_id']);
        $patched = $this->api(RequestMethodInterface::METHOD_PATCH, $path, ['mfa_policy' => 'required']);
        self::assertSame('required', self::document($patched)['mfa_policy']);

        $api = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/resource-servers', [
            'identifier' => 'https://vault.test/api/',
            'mfa_policy' => 'phishing_resistant',
        ]);
        self::assertSame('phishing_resistant', self::document($api)['mfa_policy']);
        $apiPath = '/api/v1/resource-servers/' . (string) self::document($api)['id'];
        self::assertSame('phishing_resistant', self::document(
            $this->api(RequestMethodInterface::METHOD_GET, $apiPath),
        )['mfa_policy']);
        $patchedApi = $this->api(RequestMethodInterface::METHOD_PATCH, $apiPath, ['mfa_policy' => 'optional']);
        self::assertSame('optional', self::document($patchedApi)['mfa_policy']);
    }

    public function testWithPasskeysOffThePolicyIsRefusedWhereItIsWritten(): void
    {
        // A policy nobody can meet is an outage written as a setting (§2).
        $this->boot(['CLAVIA_PASSKEYS_ENABLED' => 'false']);
        $this->adminToken();
        $application = [
            'name' => 'Vault',
            'redirect_uris' => ['https://vault.test/cb'],
            'grant_types' => ['authorization_code'],
            'response_types' => ['code'],
        ];

        self::assertPointsAtThePolicy($this->api(
            RequestMethodInterface::METHOD_POST,
            '/api/v1/clients',
            [...$application, 'mfa_policy' => 'phishing_resistant'],
        ));
        self::assertPointsAtThePolicy($this->api(
            RequestMethodInterface::METHOD_POST,
            '/api/v1/resource-servers',
            ['identifier' => 'https://vault.test/api/', 'mfa_policy' => 'phishing_resistant'],
        ));

        // What needs no passkey is still theirs to set, and an update is held to the same rule.
        $client = $this->api(
            RequestMethodInterface::METHOD_POST,
            '/api/v1/clients',
            [...$application, 'mfa_policy' => 'required'],
        );
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $client->getStatusCode(), (string) $client->getBody());
        $path = '/api/v1/clients/' . rawurlencode((string) self::document($client)['client_id']);
        self::assertPointsAtThePolicy(
            $this->api(RequestMethodInterface::METHOD_PATCH, $path, ['mfa_policy' => 'phishing_resistant']),
        );
        self::assertSame(
            'required',
            self::document($this->api(RequestMethodInterface::METHOD_GET, $path))['mfa_policy'],
            'Nothing changed.',
        );
        $api = $this->api(
            RequestMethodInterface::METHOD_POST,
            '/api/v1/resource-servers',
            ['identifier' => 'https://vault.test/api/'],
        );
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $api->getStatusCode(), (string) $api->getBody());
        self::assertPointsAtThePolicy($this->api(
            RequestMethodInterface::METHOD_PATCH,
            '/api/v1/resource-servers/' . (string) self::document($api)['id'],
            ['mfa_policy' => 'phishing_resistant'],
        ));
    }

    // ── Applications asking for a passkey ───────────────────────────────────────

    public function testAPasskeyHolderStepsUpWithItAndTheTokensSayPhr(): void
    {
        $this->passkeyRequiringClient();
        $user = $this->user();
        $this->submitLogin();
        $authenticator = SoftwareAuthenticator::generate(CoseAlgorithm::ES256);
        $this->passkeyOf($user, $authenticator);
        $before = $this->session($this->cookie(self::SESSION_COOKIE));
        self::assertNotNull($before);
        [$verifier, $challenge] = $this->makePkcePair();

        $asked = $this->get('/oauth2/authorize', $this->authorizeParams($challenge, ['scope' => 'openid']));

        self::assertSame('/auth/mfa', $asked->getHeaderLine('Location'));
        $page = $this->get('/auth/mfa');
        self::assertStringContainsString('Use my passkey', (string) $page->getBody());
        // Nothing but the passkey can answer: no code is asked for, and nobody signs in again.
        self::assertStringNotContainsString('action="/auth/mfa" ', (string) $page->getBody());
        self::assertStringNotContainsString('type="password"', (string) $page->getBody());

        $answered = $this->answerWithPasskey($authenticator, $user);

        self::assertStringStartsWith('/oauth2/authorize?', $answered->getHeaderLine('Location'));
        $after = $this->session($this->cookie(self::SESSION_COOKIE));
        self::assertNotNull($after);
        self::assertSame($before->sid, $after->sid);
        self::assertSame(['pwd', 'hwk', 'mfa'], self::methodsOf($after->methods));
        $code = $this->extractCode($this->get($answered->getHeaderLine('Location')));
        $tokens = self::json($this->post('/oauth2/token', $this->tokenRequest($code, $verifier)));
        self::assertIsString($tokens['id_token']);
        self::assertSame('phr', $this->verifiedIdToken($tokens['id_token'])['claims']['acr']);
    }

    public function testASignInThatUsedAPasskeyIsLetInAsItIs(): void
    {
        $this->passkeyRequiringClient();
        $user = $this->user();
        $authenticator = SoftwareAuthenticator::generate(CoseAlgorithm::EdDSA);
        $this->passkeyOf($user, $authenticator);
        // A password, then the passkey as the second factor: already `phr`.
        $this->submitLogin(nextUrl: '/auth/after');
        $this->answerWithPasskey($authenticator, $user);

        $idToken = $this->completeFlow('openid')['id_token'];

        self::assertIsString($idToken);
        self::assertSame('phr', $this->verifiedIdToken($idToken)['claims']['acr']);
    }

    public function testPromptNoneIsToldThatSomethingMustBeShown(): void
    {
        $this->passkeyRequiringClient();
        $user = $this->user();
        $this->submitLogin();
        $this->passkeyOf($user, SoftwareAuthenticator::generate(CoseAlgorithm::ES256));

        $response = $this->authorize(['prompt' => 'none']);

        self::assertSame('interaction_required', self::locationQuery($response)['error'] ?? null);
    }

    // ── Making a passkey on the way (§5.2) ──────────────────────────────────────

    public function testSomebodyWithoutAPasskeyMakesOneOnTheWayAndGoesOn(): void
    {
        $this->passkeyRequiringClient();
        $user = $this->verifiedUser();
        $this->submitLogin();
        [$verifier, $challenge] = $this->makePkcePair();

        $sent = $this->get('/oauth2/authorize', $this->authorizeParams($challenge, ['scope' => 'openid']));

        self::assertStringStartsWith('/auth/passkeys/setup?state=', $sent->getHeaderLine('Location'));
        $setup = $this->get($sent->getHeaderLine('Location'));
        self::assertSame(StatusCodeInterface::STATUS_OK, $setup->getStatusCode(), (string) $setup->getBody());
        // #411: the heading names who asks, the subtitle why.
        self::assertStringContainsString('<h1>Test public client needs a passkey</h1>', (string) $setup->getBody());
        self::assertStringContainsString(
            'It accepts only sign-ins that cannot be phished.',
            (string) $setup->getBody(),
        );
        // No script on the page that explains: only the page that makes the passkey runs one.
        self::assertStringNotContainsString("script-src 'self'", $setup->getHeaderLine('Content-Security-Policy'));

        $authenticator = SoftwareAuthenticator::generate(CoseAlgorithm::ES256);
        $codes = $this->makePasskey($setup, $user, $authenticator);

        // The account's first second factor: recovery codes, shown once.
        self::assertSame(StatusCodeInterface::STATUS_OK, $codes->getStatusCode(), (string) $codes->getBody());
        // The owner is told: if somebody else made it, this is the one signal they get.
        $mail = $this->container()->get(MailOutbox::class)->recent(1)[0] ?? null;
        self::assertNotNull($mail);
        self::assertSame(self::TEST_USER_EMAIL, $mail->to);
        self::assertStringContainsString('A passkey was added', $mail->subject);
        // Making it proves nothing yet: the session is as it was.
        $session = $this->session($this->cookie(self::SESSION_COOKIE));
        self::assertNotNull($session);
        self::assertSame(['pwd'], self::methodsOf($session->methods));

        // Back to the request, which now asks for the passkey just made.
        $continued = $this->post('/auth/mfa/enroll/continue', [
            'csrf_token' => self::csrfTokenFrom($codes),
            'state' => self::stateIn($codes),
        ]);
        self::assertStringStartsWith('/oauth2/authorize?', $continued->getHeaderLine('Location'));
        self::assertSame('/auth/mfa', $this->get($continued->getHeaderLine('Location'))->getHeaderLine('Location'));
        $answered = $this->answerWithPasskey($authenticator, $user);

        $code = $this->extractCode($this->get($answered->getHeaderLine('Location')));
        $tokens = self::json($this->post('/oauth2/token', $this->tokenRequest($code, $verifier)));
        self::assertIsString($tokens['id_token']);
        self::assertSame('phr', $this->verifiedIdToken($tokens['id_token'])['claims']['acr']);
    }

    public function testAnAuthenticatorAppIsGivenFirstThenAPasskeyIsMade(): void
    {
        // A person climbs with what they hold before they enrol more (§5.1, item 3).
        $this->passkeyRequiringClient();
        $secret = $this->appEnrolled();

        self::assertSame('/auth/mfa', $this->authorize()->getHeaderLine('Location'));
        $page = $this->get('/auth/mfa');
        self::assertStringNotContainsString('Use my passkey', (string) $page->getBody());
        $this->clock->advance(Totp::PERIOD);
        $answered = $this->post('/auth/mfa', [
            'code' => Totp::codeAt($secret, $this->clock->now()),
            'csrf_token' => self::csrfTokenFrom($page),
        ]);

        // The same request, decided again with two factors given: now the passkey. The address was
        // never verified, and need not be: every factor the account holds was given.
        $again = $this->get($answered->getHeaderLine('Location'));
        self::assertStringStartsWith('/auth/passkeys/setup?state=', $again->getHeaderLine('Location'));
    }

    public function testWithNoSecondFactorAnUnverifiedAddressIsRefused(): void
    {
        // Trust on first use needs somewhere to send the notice.
        $this->passkeyRequiringClient();
        $this->user();
        $this->submitLogin();

        $response = $this->authorize();

        self::assertSame(StatusCodeInterface::STATUS_FOUND, $response->getStatusCode());
        self::assertSame('unmet_authentication_requirements', self::locationQuery($response)['error'] ?? null);
    }

    public function testSigningInAgainComesBackToThePasskeyPage(): void
    {
        // Making a passkey takes a recent sign-in; the request must survive making one again.
        $this->passkeyRequiringClient();
        $this->verifiedUser();
        $this->submitLogin();
        $this->clock->advance(601);
        $address = $this->authorize()->getHeaderLine('Location');
        $setup = $this->get($address);

        $sent = $this->post('/auth/passkeys/new', [
            'csrf_token' => self::csrfTokenFrom($setup),
            'state' => self::stateIn($setup),
        ]);

        self::assertStringStartsWith('/auth/login?state=', $sent->getHeaderLine('Location'));
        $state = self::locationQuery($sent)['state'] ?? null;
        self::assertIsString($state);
        self::assertSame($address, $this->submitLogin(state: $state)->getHeaderLine('Location'));
    }

    public function testThePasskeyPageNeedsARequestThatIsStillThere(): void
    {
        $this->user();
        $this->submitLogin();

        // A handle that names nothing: the sign-in expired, as on the login page.
        $gone = $this->get('/auth/passkeys/setup', ['state' => 'no-such-request']);
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $gone->getStatusCode());
        self::assertStringContainsString('Sign-in expired', (string) $gone->getBody());
        // A request held for something else, or none: the account's own passkeys.
        $other = $this->get('/auth/passkeys/setup', ['state' => $this->storeLoginState('/auth/after')]);
        self::assertSame('/auth/passkeys', $other->getHeaderLine('Location'));
        self::assertSame('/auth/passkeys', $this->get('/auth/passkeys/setup')->getHeaderLine('Location'));
    }

    public function testWithPasskeysOffNobodyIsAskedForACodeThatLeadsNowhere(): void
    {
        $this->boot(['CLAVIA_PASSKEYS_ENABLED' => 'false']);
        $this->clock = $this->freezeClock();
        $this->passkeyRequiringClient();
        $this->appEnrolled();

        $response = $this->authorize();

        self::assertSame('unmet_authentication_requirements', self::locationQuery($response)['error'] ?? null);
    }

    // ── A lost passkey (§5.3) ───────────────────────────────────────────────────

    public function testSomebodyWhoLostTheirPasskeyAddsOneAfterARecoveryCode(): void
    {
        $this->passkeyRequiringClient();
        $user = $this->user();
        $this->passkeyOf($user, SoftwareAuthenticator::generate(CoseAlgorithm::ES256));
        $this->signInWithARecoveryCode($user);
        [$verifier, $challenge] = $this->makePkcePair();

        $asked = $this->get('/oauth2/authorize', $this->authorizeParams($challenge, ['scope' => 'openid']));

        // The account lists a passkey, so it is asked for; the page offers the way to another.
        self::assertSame('/auth/mfa', $asked->getHeaderLine('Location'));
        $page = $this->get('/auth/mfa');
        self::assertStringContainsString("Can't use your passkey?", html_entity_decode((string) $page->getBody()));
        $sent = $this->post('/auth/mfa/passkey/new', ['csrf_token' => self::csrfTokenFrom($page)]);
        self::assertStringStartsWith('/auth/passkeys/setup?state=', $sent->getHeaderLine('Location'));
        self::assertNull($this->cookie('clavia_mfa', '/auth'), 'The step-up is over.');

        $replacement = SoftwareAuthenticator::generate(CoseAlgorithm::EdDSA);
        $made = $this->makePasskey($this->get($sent->getHeaderLine('Location')), $user, $replacement);

        // No new recovery codes: straight back to the request, which asks for a passkey again.
        self::assertStringStartsWith('/oauth2/authorize?', $made->getHeaderLine('Location'));
        self::assertSame('/auth/mfa', $this->get($made->getHeaderLine('Location'))->getHeaderLine('Location'));
        $answered = $this->answerWithPasskey($replacement, $user);
        $code = $this->extractCode($this->get($answered->getHeaderLine('Location')));
        $tokens = self::json($this->post('/oauth2/token', $this->tokenRequest($code, $verifier)));
        self::assertIsString($tokens['id_token']);
        self::assertSame('phr', $this->verifiedIdToken($tokens['id_token'])['claims']['acr']);
    }

    public function testAOneFactorSessionIsNeverOfferedAnotherPasskey(): void
    {
        // Somebody who gave a password and nothing else has not shown they may add a factor.
        $this->passkeyRequiringClient();
        $user = $this->verifiedUser();
        $this->submitLogin();
        $this->passkeyOf($user, SoftwareAuthenticator::generate(CoseAlgorithm::ES256));
        $this->authorize();
        $page = $this->get('/auth/mfa');
        self::assertStringNotContainsString('/auth/mfa/passkey/new', (string) $page->getBody());

        $forced = $this->post('/auth/mfa/passkey/new', ['csrf_token' => self::csrfTokenFrom($page)]);

        self::assertSame('/auth/passkeys', $forced->getHeaderLine('Location'));
        self::assertCount(1, $this->container()->get(PasskeyRepository::class)->ofUser($user->id));
    }

    public function testAnAccountAtItsLimitRemovesOneFirst(): void
    {
        $this->boot(['CLAVIA_PASSKEY_MAX_PER_USER' => '1']);
        $this->clock = $this->freezeClock();
        $this->passkeyRequiringClient();
        $user = $this->user();
        $this->passkeyOf($user, SoftwareAuthenticator::generate(CoseAlgorithm::ES256));
        $this->signInWithARecoveryCode($user);
        $this->authorize();
        $page = $this->get('/auth/mfa');

        $sent = $this->post('/auth/mfa/passkey/new', ['csrf_token' => self::csrfTokenFrom($page)]);

        // To the account's passkeys, where the one that is gone can be removed.
        self::assertSame('/auth/passkeys', $sent->getHeaderLine('Location'));
    }

    public function testARecoveryCodeNeverStandsInForThePasskey(): void
    {
        // A recovery code is a recovery procedure, not a factor (#299): it adds `mfa` and no key.
        $this->passkeyRequiringClient();
        $user = $this->user();
        $this->submitLogin();
        $this->passkeyOf($user, SoftwareAuthenticator::generate(CoseAlgorithm::ES256));
        $codes = $this->container()->get(RecoveryCodeRepository::class);
        $codes->replaceAll($user->id, [RecoveryCode::digest(self::RECOVERY_CODE)], $this->clock->now());
        self::assertSame('/auth/mfa', $this->authorize()->getHeaderLine('Location'));
        $page = $this->get('/auth/mfa');
        self::assertStringNotContainsString('Lost your device?', (string) $page->getBody());

        $answered = $this->post('/auth/mfa', [
            'code' => self::RECOVERY_CODE,
            'recovery' => '1',
            'csrf_token' => self::csrfTokenFrom($page),
        ]);

        self::assertNotSame(StatusCodeInterface::STATUS_SEE_OTHER, $answered->getStatusCode());
        self::assertSame(1, $codes->unusedCount($user->id), 'The code was not even spent.');
        $session = $this->session($this->cookie(self::SESSION_COOKIE));
        self::assertNotNull($session);
        self::assertSame(['pwd'], self::methodsOf($session->methods));
    }

    public function testPasskeysTurnedOffAfterwardsFailClosed(): void
    {
        // The policy was written while passkeys were on; nobody can meet it any more.
        $this->boot(['CLAVIA_PASSKEYS_ENABLED' => 'false']);
        $this->clock = $this->freezeClock();
        $this->passkeyRequiringClient();
        $user = $this->user();
        $this->passkeyOf($user, SoftwareAuthenticator::generate(CoseAlgorithm::ES256));
        $this->submitLogin();

        $response = $this->authorize();

        self::assertSame('unmet_authentication_requirements', self::locationQuery($response)['error'] ?? null);
    }

    // ── APIs asking for a passkey ───────────────────────────────────────────────

    public function testAnApiAskingForAPasskeyAsksItOfEveryApplication(): void
    {
        $this->publicClient();
        $api = $this->machineApi();
        $this->container()->get(ResourceServerRepository::class)
            ->save($api->requiringMfa(MfaPolicy::PhishingResistant));
        $user = $this->user();
        $this->submitLogin();
        $this->passkeyOf($user, SoftwareAuthenticator::generate(CoseAlgorithm::ES256));

        $forTheApi = $this->authorize(['scope' => 'openid api:read', 'audience' => self::TEST_M2M_AUDIENCE]);
        $forNoApi = $this->authorize();

        self::assertSame('/auth/mfa', $forTheApi->getHeaderLine('Location'));
        self::assertArrayHasKey('code', self::locationQuery($forNoApi));
    }

    public function testTheStrongerOfTheApplicationsAndTheApisPolicyIsAsked(): void
    {
        // The application asks for a second factor, the API for a passkey: an app's code is not enough.
        $this->publicClient();
        $clients = $this->container()->get(ClientRepository::class);
        $client = $clients->find(ClientId::fromString(self::TEST_CLIENT_ID));
        self::assertNotNull($client);
        $clients->save($client->requiringMfa(MfaPolicy::Required));
        $this->container()->get(ResourceServerRepository::class)
            ->save($this->machineApi()->requiringMfa(MfaPolicy::PhishingResistant));
        $user = $this->user();
        $this->submitLogin();
        $authenticator = SoftwareAuthenticator::generate(CoseAlgorithm::ES256);
        $this->passkeyOf($user, $authenticator);
        $this->authorize(['scope' => 'openid api:read', 'audience' => self::TEST_M2M_AUDIENCE]);

        $answered = $this->answerWithPasskey($authenticator, $user);

        self::assertArrayHasKey('code', self::locationQuery($this->get($answered->getHeaderLine('Location'))));
    }

    // ── The device flow ─────────────────────────────────────────────────────────

    public function testTheDevicePageAsksForThePasskeyAndComesBackToTheCode(): void
    {
        $this->deviceClientAskingForAPasskey();
        $user = $this->user();
        $this->submitLogin();
        $authenticator = SoftwareAuthenticator::generate(CoseAlgorithm::ES256);
        $this->passkeyOf($user, $authenticator);
        $started = self::json($this->post('/oauth2/device/code', ['client_id' => 'tv-app', 'scope' => 'openid']));
        self::assertIsString($started['user_code']);
        $review = $this->get('/auth/device', ['user_code' => $started['user_code']]);

        $allowed = $this->post('/auth/device', [
            'user_code' => $started['user_code'],
            'decision' => 'allow',
            'csrf_token' => self::csrfTokenFrom($review),
        ]);

        self::assertSame('/auth/mfa', $allowed->getHeaderLine('Location'));
        $answered = $this->answerWithPasskey($authenticator, $user);
        self::assertStringStartsWith('/auth/device?user_code=', $answered->getHeaderLine('Location'));
    }

    public function testTheDevicePageSendsSomebodyWithoutAPasskeyToMakeOneAndBackToTheCode(): void
    {
        $this->deviceClientAskingForAPasskey();
        $user = $this->verifiedUser();
        $this->submitLogin();
        $started = self::json($this->post('/oauth2/device/code', ['client_id' => 'tv-app', 'scope' => 'openid']));
        self::assertIsString($started['user_code']);
        $review = $this->get('/auth/device', ['user_code' => $started['user_code']]);

        $allowed = $this->post('/auth/device', [
            'user_code' => $started['user_code'],
            'decision' => 'allow',
            'csrf_token' => self::csrfTokenFrom($review),
        ]);

        self::assertStringStartsWith('/auth/passkeys/setup?state=', $allowed->getHeaderLine('Location'));
        $setup = $this->get($allowed->getHeaderLine('Location'));
        self::assertStringContainsString('<h1>Living room TV needs a passkey</h1>', (string) $setup->getBody());
        $codes = $this->makePasskey($setup, $user, SoftwareAuthenticator::generate(CoseAlgorithm::ES256));
        $continued = $this->post('/auth/mfa/enroll/continue', [
            'csrf_token' => self::csrfTokenFrom($codes),
            'state' => self::stateIn($codes),
        ]);
        self::assertStringStartsWith('/auth/device?user_code=', $continued->getHeaderLine('Location'));
    }

    // ── What the tests above are made of ────────────────────────────────────────

    /** The test's public client, taking in only a sign-in with a passkey. */
    private function passkeyRequiringClient(): void
    {
        $this->publicClient();
        $clients = $this->container()->get(ClientRepository::class);
        $client = $clients->find(ClientId::fromString(self::TEST_CLIENT_ID));
        self::assertNotNull($client);
        $clients->save($client->requiringMfa(MfaPolicy::PhishingResistant));
    }

    private function deviceClientAskingForAPasskey(): void
    {
        $this->container()->get(ClientRepository::class)->save(Client::register(
            ClientId::fromString('tv-app'),
            'Living room TV',
            ClientType::Public,
            ClientAuthMethod::None,
            null,
            [],
            [GrantType::DeviceCode],
            [],
            new DateTimeImmutable(),
            connections: [ConnectionName::defaultPool()],
            mfaPolicy: MfaPolicy::PhishingResistant,
        ));
    }

    private function verifiedUser(): User
    {
        $user = $this->user();
        $user->recordEmailVerification(true, $this->clock->now());
        $this->container()->get(UserRepository::class)->save($user);

        return $user;
    }

    /** Sign in with a password, then turn an authenticator app on: a one-factor session with a factor. */
    private function appEnrolled(): TotpSecret
    {
        $this->user();
        $this->submitLogin();
        $settings = $this->get('/auth/mfa/enroll');
        $setUp = $this->post('/auth/mfa/enroll', ['csrf_token' => self::csrfTokenFrom($settings)]);
        self::assertSame(1, preg_match('#<p class="secret">([A-Z2-7]+)</p>#', (string) $setUp->getBody(), $match));
        $secret = TotpSecret::fromBase32($match[1]);
        $this->post('/auth/mfa/enroll/confirm', [
            'code' => Totp::codeAt($secret, $this->clock->now()),
            'csrf_token' => self::csrfTokenFrom($setUp),
        ]);

        return $secret;
    }

    /** A password, then a recovery code for the passkey that is gone: every factor still held, given. */
    private function signInWithARecoveryCode(User $user): void
    {
        $this->container()->get(RecoveryCodeRepository::class)
            ->replaceAll($user->id, [RecoveryCode::digest(self::RECOVERY_CODE)], $this->clock->now());
        $this->submitLogin(nextUrl: '/auth/after');
        $page = $this->get('/auth/mfa?recovery=1');
        $answered = $this->post('/auth/mfa', [
            'code' => self::RECOVERY_CODE,
            'recovery' => '1',
            'csrf_token' => self::csrfTokenFrom($page),
        ]);
        self::assertSame('/auth/after', $answered->getHeaderLine('Location'), (string) $answered->getBody());
        $session = $this->session($this->cookie(self::SESSION_COOKIE));
        self::assertNotNull($session);
        self::assertSame(['pwd', 'mfa'], self::methodsOf($session->methods));
    }

    /**
     * From the page that asks for a passkey: open the ceremony, make the passkey, post it. What the
     * person and `passkeys.js` do.
     */
    private function makePasskey(
        ResponseInterface $setup,
        User $user,
        SoftwareAuthenticator $authenticator,
    ): ResponseInterface {
        $page = $this->post('/auth/passkeys/new', [
            'csrf_token' => self::csrfTokenFrom($setup),
            'state' => self::stateIn($setup),
        ]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $page->getStatusCode(), (string) $page->getBody());
        self::assertSame(1, preg_match('#data-webauthn-create="([^"]+)"#', (string) $page->getBody(), $match));
        /** @var array{challenge: string} $options */
        $options = json_decode(html_entity_decode($match[1], ENT_QUOTES | ENT_HTML5), true, flags: JSON_THROW_ON_ERROR);

        return $this->post('/auth/passkeys', [
            'credential' => $authenticator->register(
                WebAuthnChallenge::reconstitute(
                    Base64Url::decode($options['challenge']),
                    WebAuthnPurpose::Registration,
                    $user->id,
                    null,
                    new DateTimeImmutable('+5 minutes'),
                ),
                $this->container()->get(RelyingParty::class),
            ),
            'name' => 'Made on the way',
            'csrf_token' => self::csrfTokenFrom($page),
            'state' => self::stateIn($page),
        ]);
    }

    /** The held request's handle, as a page's forms carry it. */
    private static function stateIn(ResponseInterface $page): string
    {
        self::assertSame(1, preg_match('#name="state" value="([^"]+)"#', (string) $page->getBody(), $match));

        return html_entity_decode($match[1], ENT_QUOTES | ENT_HTML5);
    }

    /**
     * @param array<string, string|null> $overrides
     */
    private function authorize(array $overrides = []): ResponseInterface
    {
        return $this->get('/oauth2/authorize', $this->authorizeParams($this->makePkcePair()[1], $overrides));
    }

    /** Read the options from the second-factor page, sign them, post them: what `passkeys.js` does. */
    private function answerWithPasskey(SoftwareAuthenticator $authenticator, User $user): ResponseInterface
    {
        $page = $this->get('/auth/mfa');
        self::assertSame(StatusCodeInterface::STATUS_OK, $page->getStatusCode(), (string) $page->getBody());
        self::assertSame(1, preg_match('#data-webauthn-get="([^"]+)"#', (string) $page->getBody(), $match));
        /** @var array{challenge: string} $options */
        $options = json_decode(html_entity_decode($match[1], ENT_QUOTES | ENT_HTML5), true, flags: JSON_THROW_ON_ERROR);

        $answered = $this->post('/auth/mfa/passkey', [
            'credential' => $authenticator->authenticate(
                WebAuthnChallenge::reconstitute(
                    Base64Url::decode($options['challenge']),
                    WebAuthnPurpose::SecondFactor,
                    $user->id,
                    Digest::of('unused by the authenticator'),
                    new DateTimeImmutable('+5 minutes'),
                ),
                $this->container()->get(RelyingParty::class),
                $user->id,
                signCount: 1,
            ),
            'csrf_token' => self::csrfTokenFrom($page),
        ]);
        self::assertSame(
            StatusCodeInterface::STATUS_SEE_OTHER,
            $answered->getStatusCode(),
            (string) $answered->getBody(),
        );

        return $answered;
    }

    /** A passkey of this authenticator on the account, as a registration would have made it. */
    private function passkeyOf(User $user, SoftwareAuthenticator $authenticator): Passkey
    {
        $rp = $this->container()->get(RelyingParty::class);
        $random = $this->container()->get(RandomSource::class);
        $registration = WebAuthnChallenge::forRegistration($random, $user->id, $this->clock->now(), 300);
        $verified = $this->container()->get(PasskeyVerifier::class)->verifyRegistration(
            $authenticator->register($registration, $rp),
            $registration,
            $rp,
        );
        $passkey = Passkey::register(
            PasskeyId::generate($random),
            $user->id,
            $verified->credentialId,
            $verified->publicKey,
            $verified->algorithm,
            $verified->signCount,
            $verified->transports,
            $verified->aaguid,
            $verified->backupEligible,
            $verified->backedUp,
            PasskeyName::fromString('Key'),
            $this->clock->now(),
        );
        $this->container()->get(PasskeyRepository::class)->save($passkey);

        return $passkey;
    }

    private static function assertPointsAtThePolicy(ResponseInterface $response): void
    {
        self::assertSame(
            StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
            $response->getStatusCode(),
            (string) $response->getBody(),
        );
        self::assertSame(
            [[
                'pointer' => '/mfa_policy',
                'detail' => 'This policy asks for a passkey, and passkeys are turned off on this server.',
            ]],
            self::document($response)['errors'] ?? null,
        );
    }

    /**
     * @param list<\Clavia\Domain\Authentication\AuthenticationMethod> $methods
     *
     * @return list<string>
     */
    private static function methodsOf(array $methods): array
    {
        return array_map(static fn ($method): string => $method->value, $methods);
    }
}
