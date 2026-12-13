<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Domain\Authentication\Mfa\Totp;
use Clavia\Domain\Authentication\Mfa\TotpSecret;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\LoginFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\RequestObjectSigner;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * A signed request object sent by value to `/oauth2/authorize` (RFC 9101 §5.1, OpenID Connect Core §6.1;
 * docs/design/signed-authorization-requests.md §5.4, #383): the object's parameters alone are the request,
 * it is held by reference through every page in between (sign-in, consent, step-up) and keeps its
 * signature there, and one that does not stand is shown, never redirected.
 */
final class RequestObjectByValueTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use LoginFixtures;

    private const string ISSUER = 'https://auth.clavia.test';
    private const string MFA = 'http://schemas.openid.net/pape/policies/2007/06/multi-factor';

    private RequestObjectSigner $signer;
    private FrozenClock $clock;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->clock = $this->freezeClock();
        $this->signer = RequestObjectSigner::ed25519();
        $this->user();
    }

    public function testDiscoverySaysTheEndpointTakesARequestObject(): void
    {
        self::assertTrue(self::json($this->get('/.well-known/openid-configuration'))['request_parameter_supported']);
    }

    /** RFC 9101 §6.3: what the object says is the request; the query around it counts for nothing. */
    public function testASignedRequestYieldsACodeForTheObjectsParametersAlone(): void
    {
        $this->keyedClient();
        $this->submitLogin();
        [$verifier, $challenge] = $this->makePkcePair();

        $response = $this->get('/oauth2/authorize', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $this->object($challenge, ['state' => 'signed']),
            'state' => 'outer',
            'redirect_uri' => 'https://evil.test/cb',
            'scope' => 'openid email',
        ]);

        self::assertStringStartsWith(self::TEST_REDIRECT_URI . '?', $response->getHeaderLine('Location'));
        self::assertSame('signed', self::locationQuery($response)['state'] ?? null);
        $code = $this->extractCode($response);
        $tokens = self::json($this->post('/oauth2/token', $this->tokenRequest($code, $verifier)));
        self::assertSame('openid', $tokens['scope'] ?? null, 'The scope is the object\'s, not the query\'s.');
    }

    /** Held for the sign-in by reference: the object's parameters never come back in the address bar. */
    public function testASignInInBetweenResumesTheRequestByReference(): void
    {
        $this->keyedClient(required: true);
        [$verifier, $challenge] = $this->makePkcePair();

        $toLogin = $this->byValue($this->object($challenge, ['state' => 'resumed']));
        self::assertStringStartsWith('/auth/login?state=', $toLogin->getHeaderLine('Location'));
        parse_str((string) parse_url($toLogin->getHeaderLine('Location'), PHP_URL_QUERY), $login);
        $back = $this->submitLogin(state: (string) $login['state'])->getHeaderLine('Location');

        parse_str((string) parse_url($back, PHP_URL_QUERY), $resumed);
        self::assertSame(['client_id', 'request_uri'], array_keys($resumed));
        $response = $this->get($back);
        self::assertSame('resumed', self::locationQuery($response)['state'] ?? null, 'Still signed: not refused.');
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->post('/oauth2/token', $this->tokenRequest($this->extractCode($response), $verifier))
                ->getStatusCode(),
        );
    }

    public function testTheConsentScreenInBetweenResumesTheRequestByReference(): void
    {
        $this->keyedClient(required: true);
        $this->submitLogin();
        [$verifier, $challenge] = $this->makePkcePair();

        $asked = $this->byValue($this->object($challenge, ['prompt' => 'consent', 'state' => 'consented']));
        self::assertStringStartsWith('/auth/consent?state=', $asked->getHeaderLine('Location'));
        $state = self::locationQuery($asked)['state'];
        $page = $this->get('/auth/consent', ['state' => $state]);
        $allowed = $this->post('/auth/consent', [
            'csrf_token' => self::csrfTokenFrom($page),
            'state' => $state,
            'decision' => 'allow',
        ]);

        $back = $allowed->getHeaderLine('Location');
        parse_str((string) parse_url($back, PHP_URL_QUERY), $resumed);
        self::assertSame(['client_id', 'request_uri'], array_keys($resumed));
        $response = $this->get($back);
        self::assertSame('consented', self::locationQuery($response)['state'] ?? null);
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->post('/oauth2/token', $this->tokenRequest($this->extractCode($response), $verifier))
                ->getStatusCode(),
        );
    }

    public function testAStepUpInBetweenResumesTheRequestByReference(): void
    {
        $this->keyedClient(required: true);
        $secret = $this->signedInWithAnAppEnrolled();
        [$verifier, $challenge] = $this->makePkcePair();

        $asked = $this->byValue($this->object($challenge, ['acr_values' => self::MFA, 'state' => 'stepped']));
        self::assertSame('/auth/mfa', $asked->getHeaderLine('Location'), (string) $asked->getBody());
        $page = $this->get('/auth/mfa');
        $this->clock->advance(Totp::PERIOD);
        $answered = $this->post('/auth/mfa', [
            'code' => Totp::codeAt($secret, $this->clock->now()),
            'csrf_token' => self::csrfTokenFrom($page),
        ]);

        $back = $answered->getHeaderLine('Location');
        parse_str((string) parse_url($back, PHP_URL_QUERY), $resumed);
        self::assertSame(['client_id', 'request_uri'], array_keys($resumed));
        $response = $this->get($back);
        self::assertSame('stepped', self::locationQuery($response)['state'] ?? null);
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->post('/oauth2/token', $this->tokenRequest($this->extractCode($response), $verifier))
                ->getStatusCode(),
        );
    }

    /** Until it verifies, its redirect URI is somebody's claim: the refusal is shown, and logged. */
    public function testAnObjectThatDoesNotStandIsShownNotRedirected(): void
    {
        $this->keyedClient();
        $this->submitLogin();
        $forged = RequestObjectSigner::ed25519($this->signer->kid)->sign($this->claims($this->makePkcePair()[1]));

        $response = $this->byValue($forged);

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode());
        self::assertSame('', $response->getHeaderLine('Location'));
        self::assertTrue($this->logger->hasRecordContaining('bad_signature'));
    }

    /** RFC 9126 §6: a signed request by value was not pushed. */
    public function testAClientRequiredToPushIsRefusedARequestByValue(): void
    {
        $client = $this->keyedClient();
        $this->container()->get(ClientRepository::class)->save($client->withPushedAuthorizationRequestsRequired(true));
        $this->submitLogin();

        $response = $this->byValue($this->object($this->makePkcePair()[1], ['state' => 'by-value']));

        // The object verified, so its redirect URI is trusted to carry the refusal.
        self::assertSame('invalid_request', self::locationQuery($response)['error'] ?? null);
        self::assertSame('by-value', self::locationQuery($response)['state'] ?? null);
    }

    private function byValue(string $object): ResponseInterface
    {
        return $this->get('/oauth2/authorize', ['client_id' => self::TEST_CLIENT_ID, 'request' => $object]);
    }

    /**
     * @param array<string, mixed> $with
     */
    private function object(string $challenge, array $with = []): string
    {
        return $this->signer->sign($this->claims($challenge, $with));
    }

    /**
     * @param array<string, mixed> $with
     *
     * @return array<string, mixed>
     */
    private function claims(string $challenge, array $with = []): array
    {
        return $with + RequestObjectSigner::claims(self::TEST_CLIENT_ID, self::ISSUER, [
            'response_type' => 'code',
            'redirect_uri' => self::TEST_REDIRECT_URI,
            'scope' => 'openid',
            'state' => 'test-state-value',
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ], $this->clock->now()->getTimestamp());
    }

    /** The public test client, holding the signer's key, and required to sign or not. */
    private function keyedClient(bool $required = false): \Clavia\Domain\Client\Client
    {
        $this->publicClient();
        /** @var ClientRepository $clients */
        $clients = $this->container()->get(ClientRepository::class);
        $client = $clients->find(ClientId::fromString(self::TEST_CLIENT_ID));
        self::assertNotNull($client);
        $keyed = $client->withRequestObjects($this->signer->jwks(), null, $required);
        $clients->save($keyed);

        return $keyed;
    }

    /** Sign in with a password, then turn an authenticator app on: a one-factor session. */
    private function signedInWithAnAppEnrolled(): TotpSecret
    {
        $this->submitLogin();
        $settings = $this->get('/auth/mfa/enroll');
        $setUp = $this->post('/auth/mfa/enroll', ['csrf_token' => self::csrfTokenFrom($settings)]);
        self::assertSame(1, preg_match('#<p class="secret">([A-Z2-7]+)</p>#', (string) $setUp->getBody(), $match));
        $secret = TotpSecret::fromBase32($match[1]);
        $confirmed = $this->post('/auth/mfa/enroll/confirm', [
            'code' => Totp::codeAt($secret, $this->clock->now()),
            'csrf_token' => self::csrfTokenFrom($setUp),
        ]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $confirmed->getStatusCode());

        return $secret;
    }
}
