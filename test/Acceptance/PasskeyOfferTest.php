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
use Clavia\Domain\Authentication\MfaPolicy;
use Clavia\Domain\Authentication\Passkey\CoseAlgorithm;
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
use Clavia\Domain\Connection\ConnectionRepository;
use Clavia\Domain\Identity\User;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Shared\Base64Url;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\LoginFixtures;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\SoftwareAuthenticator;
use DateTimeImmutable;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * Offering a passkey after a sign-in without one (docs/design/passkey-policies.md §5.4, slice 3):
 * an explicit page between sign-in and consent, always skippable, once per account per interval,
 * and only where the connection says so.
 */
final class PasskeyOfferTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use LoginFixtures;
    use MachineFixtures;
    use ManagementFixtures;

    private const string MAIL_ADDRESS = 'ada@clavia.dev';

    private FrozenClock $clock;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->clock = $this->freezeClock();
    }

    // ── The Management API ──────────────────────────────────────────────────────

    public function testOperatorsSwitchTheOfferOnAPoolAndOnTheEmailConnectionOnly(): void
    {
        $this->adminToken();

        $pool = $this->api(
            RequestMethodInterface::METHOD_PATCH,
            '/api/v1/connections/' . ConnectionName::defaultPool()->value,
            ['offer_passkeys' => true],
        );
        self::assertSame(StatusCodeInterface::STATUS_OK, $pool->getStatusCode(), (string) $pool->getBody());
        self::assertTrue(self::document($pool)['offer_passkeys']);
        $email = $this->api(RequestMethodInterface::METHOD_PATCH, '/api/v1/connections/email', [
            'offer_passkeys' => true,
        ]);
        self::assertTrue(self::document($email)['offer_passkeys']);

        $google = $this->api(RequestMethodInterface::METHOD_PATCH, '/api/v1/connections/google', [
            'offer_passkeys' => true,
        ]);
        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $google->getStatusCode());
        self::assertSame('/offer_passkeys', self::document($google)['errors'][0]['pointer'] ?? null);
        $unchanged = $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/connections/google');
        self::assertFalse(self::document($unchanged)['offer_passkeys']);
    }

    // ── The offer ───────────────────────────────────────────────────────────────

    public function testAPasswordSignInIsOfferedAPasskeyAndNotNowGoesOn(): void
    {
        $this->offeringPool();
        $this->publicClient();
        $this->user();
        $this->submitLogin();
        [$verifier, $challenge] = $this->makePkcePair();

        $sent = $this->get('/oauth2/authorize', $this->authorizeParams($challenge));

        self::assertStringStartsWith('/auth/passkeys/setup?state=', $sent->getHeaderLine('Location'));
        $page = $this->get($sent->getHeaderLine('Location'));
        self::assertSame(StatusCodeInterface::STATUS_OK, $page->getStatusCode(), (string) $page->getBody());
        self::assertStringContainsString('Sign in faster next time', (string) $page->getBody());
        self::assertStringContainsString('Create a passkey', (string) $page->getBody());
        // The module reveals the button where a passkey can be made; without it, "Continue".
        self::assertStringContainsString("script-src 'self'", $page->getHeaderLine('Content-Security-Policy'));
        self::assertStringContainsString('Not now', (string) $page->getBody());
        // #411: when it would be offered again, from CLAVIA_PASSKEY_OFFER_INTERVAL_DAYS, revealed with the offer.
        self::assertStringContainsString(
            '<p class="hint centred after-buttons" data-webauthn-offer hidden>We will not ask again for 30 days.</p>',
            (string) $page->getBody(),
        );

        $declined = $this->post('/auth/mfa/enroll/continue', [
            'csrf_token' => self::csrfTokenFrom($page),
            'state' => self::stateIn($page),
        ]);

        // The request, untouched, and not offered again: a code.
        self::assertStringStartsWith('/oauth2/authorize?', $declined->getHeaderLine('Location'));
        $code = $this->extractCode($this->get($declined->getHeaderLine('Location')));
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->post('/oauth2/token', $this->tokenRequest($code, $verifier))->getStatusCode(),
        );
        self::assertSame([], $this->container()->get(PasskeyRepository::class)->ofUser($this->account()->id));
    }

    public function testItIsNotOfferedAgainWithinTheInterval(): void
    {
        $this->offeringPool();
        $this->publicClient();
        $this->user();
        $this->submitLogin();
        $this->authorize();

        $this->clock->advance(29 * 86400);
        $this->clearCookies();
        $this->submitLogin();
        self::assertArrayHasKey('code', self::locationQuery($this->authorize()));
        // Past the interval it is offered again: Redis keeps real time, so OfferPasskeyTest shows it.
    }

    public function testAcceptingMakesAPasskeyLikeAnyOtherAndGoesOn(): void
    {
        $this->offeringPool();
        $this->publicClient();
        $user = $this->user();
        $this->submitLogin();
        $page = $this->get($this->authorize()->getHeaderLine('Location'));

        $codes = $this->makePasskey($page, $user);

        // The account's first second factor: recovery codes, then back to the request.
        self::assertStringContainsString('Your passkey is ready', (string) $codes->getBody());
        self::assertCount(1, $this->container()->get(PasskeyRepository::class)->ofUser($user->id));
        // An accepted offer is the account page's passkey: no notice is mailed for it.
        self::assertSame([], $this->container()->get(MailOutbox::class)->recent(5));
        $continued = $this->post('/auth/mfa/enroll/continue', [
            'csrf_token' => self::csrfTokenFrom($codes),
            'state' => self::stateIn($codes),
        ]);
        self::assertArrayHasKey('code', self::locationQuery($this->get($continued->getHeaderLine('Location'))));
    }

    public function testAnEmailedCodeIsOfferedAPasskeyWhereTheEmailConnectionOffersThem(): void
    {
        $connections = $this->container()->get(ConnectionRepository::class);
        $email = $connections->find(ConnectionName::email());
        self::assertNotNull($email);
        $connections->save($email->switched(null, null, null, offersPasskeys: true));
        $this->publicClient();
        [, $challenge] = $this->makePkcePair();
        $login = $this->get('/oauth2/authorize', $this->authorizeParams($challenge));
        $state = self::locationQuery($login)['state'] ?? null;
        self::assertIsString($state);
        $page = $this->get('/auth/login', ['state' => $state]);
        $this->post('/auth/passwordless/start', [
            'email' => self::MAIL_ADDRESS,
            'mode' => 'code',
            'csrf_token' => self::csrfTokenFrom($page),
            'state' => $state,
        ]);
        $mail = $this->container()->get(MailOutbox::class)->recent(1)[0] ?? null;
        self::assertNotNull($mail);
        self::assertSame(1, preg_match('/\b(\d{6})\b/', $mail->text, $match));

        $signedIn = $this->post('/auth/passwordless/code', [
            'code' => $match[1],
            'csrf_token' => self::csrfTokenFrom($this->get('/auth/login')),
        ]);

        $again = $this->get($signedIn->getHeaderLine('Location'));
        self::assertStringStartsWith('/auth/passkeys/setup?state=', $again->getHeaderLine('Location'));
    }

    // ── Never offered ───────────────────────────────────────────────────────────

    public function testAPoolThatDoesNotOfferOffersNothing(): void
    {
        $this->publicClient();
        $this->user();
        $this->submitLogin();

        self::assertArrayHasKey('code', self::locationQuery($this->authorize()));
    }

    public function testNothingIsShownWithPromptNone(): void
    {
        $this->offeringPool();
        $this->publicClient();
        $this->user();
        $this->submitLogin();

        self::assertArrayHasKey('code', self::locationQuery($this->authorize(['prompt' => 'none'])));
    }

    public function testARequiredPasskeyWinsOverTheOffer(): void
    {
        $this->offeringPool();
        $this->publicClient();
        $clients = $this->container()->get(ClientRepository::class);
        $client = $clients->find(ClientId::fromString(self::TEST_CLIENT_ID));
        self::assertNotNull($client);
        $clients->save($client->requiringMfa(MfaPolicy::PhishingResistant));
        $user = $this->user();
        $user->recordEmailVerification(true, $this->clock->now());
        $this->container()->get(UserRepository::class)->save($user);
        $this->submitLogin();

        $page = $this->get($this->authorize()->getHeaderLine('Location'));

        self::assertStringContainsString('needs a passkey</h1>', (string) $page->getBody());
        self::assertStringNotContainsString('Not now', (string) $page->getBody());
    }

    public function testTheDevicePageOffersNothing(): void
    {
        $this->offeringPool();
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
        ));
        $this->user();
        $this->submitLogin();
        $started = self::json($this->post('/oauth2/device/code', ['client_id' => 'tv-app', 'scope' => 'openid']));
        self::assertIsString($started['user_code']);
        $review = $this->get('/auth/device', ['user_code' => $started['user_code']]);

        $allowed = $this->post('/auth/device', [
            'user_code' => $started['user_code'],
            'decision' => 'allow',
            'csrf_token' => self::csrfTokenFrom($review),
        ]);

        self::assertSame(StatusCodeInterface::STATUS_OK, $allowed->getStatusCode(), (string) $allowed->getBody());
        self::assertStringNotContainsString('Sign in faster', (string) $allowed->getBody());
    }

    // ── What the tests above are made of ────────────────────────────────────────

    private function offeringPool(): void
    {
        $connections = $this->container()->get(ConnectionRepository::class);
        $pool = $connections->find(ConnectionName::defaultPool());
        self::assertNotNull($pool);
        $connections->save($pool->switched(null, null, null, offersPasskeys: true));
    }

    /**
     * @param array<string, string|null> $overrides
     */
    private function authorize(array $overrides = []): ResponseInterface
    {
        return $this->get('/oauth2/authorize', $this->authorizeParams($this->makePkcePair()[1], $overrides));
    }

    private function makePasskey(ResponseInterface $offer, User $user): ResponseInterface
    {
        $page = $this->post('/auth/passkeys/new', [
            'csrf_token' => self::csrfTokenFrom($offer),
            'state' => self::stateIn($offer),
        ]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $page->getStatusCode(), (string) $page->getBody());
        self::assertSame(1, preg_match('#data-webauthn-create="([^"]+)"#', (string) $page->getBody(), $match));
        /** @var array{challenge: string} $options */
        $options = json_decode(html_entity_decode($match[1], ENT_QUOTES | ENT_HTML5), true, flags: JSON_THROW_ON_ERROR);

        return $this->post('/auth/passkeys', [
            'credential' => SoftwareAuthenticator::generate(CoseAlgorithm::ES256)->register(
                WebAuthnChallenge::reconstitute(
                    Base64Url::decode($options['challenge']),
                    WebAuthnPurpose::Registration,
                    $user->id,
                    null,
                    new DateTimeImmutable('+5 minutes'),
                ),
                $this->container()->get(RelyingParty::class),
            ),
            'name' => 'Offered',
            'csrf_token' => self::csrfTokenFrom($page),
            'state' => self::stateIn($page),
        ]);
    }

    private function account(): User
    {
        $user = $this->container()->get(UserRepository::class)
            ->findByEmail(ConnectionName::defaultPool(), self::TEST_USER_EMAIL);
        self::assertNotNull($user);

        return $user;
    }

    /** The held request's handle, as a page's forms carry it. */
    private static function stateIn(ResponseInterface $page): string
    {
        self::assertSame(1, preg_match('#name="state" value="([^"]+)"#', (string) $page->getBody(), $match));

        return html_entity_decode($match[1], ENT_QUOTES | ENT_HTML5);
    }
}
