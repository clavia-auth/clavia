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
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Shared\Clock;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\LoginFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\RequestObjectSigner;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * Signed authorization requests pushed to `/oauth2/par` (RFC 9101, RFC 9126 §3;
 * docs/design/signed-authorization-requests.md §5.3, #382): the object's parameters alone are the
 * request, every object that does not stand is one `invalid_request_object`, and a client required to
 * sign gets nothing any other way, the request it resumes after signing in included.
 */
final class SignedRequestObjectTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use LoginFixtures;

    private const string ISSUER = 'https://auth.clavia.test';

    private RequestObjectSigner $signer;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->signer = RequestObjectSigner::es256();
    }

    public function testDiscoveryNamesTheAlgorithmsAndRequiresSigningOfNoClientByDefault(): void
    {
        $document = self::json($this->get('/.well-known/openid-configuration'));

        self::assertSame(
            ['ES256', 'Ed25519', 'EdDSA', 'RS256'],
            $document['request_object_signing_alg_values_supported'],
        );
        self::assertFalse($document['require_signed_request_object']);
    }

    /** RFC 9101 §6.3: what the object says is the request; the form around it counts for nothing. */
    public function testASignedRequestYieldsACodeForTheObjectsParametersAlone(): void
    {
        $this->user();
        $this->keyedClient();
        $this->submitLogin();
        [$verifier, $challenge] = $this->makePkcePair();

        $pushed = $this->post('/oauth2/par', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $this->object($challenge, ['state' => 'signed']),
            'state' => 'outer',
            'redirect_uri' => 'https://evil.test/cb',
            'scope' => 'openid email',
        ]);

        self::assertSame(StatusCodeInterface::STATUS_CREATED, $pushed->getStatusCode(), (string) $pushed->getBody());
        $response = $this->byReference(self::requestUri($pushed));
        self::assertStringStartsWith(self::TEST_REDIRECT_URI . '?', $response->getHeaderLine('Location'));
        self::assertSame('signed', self::locationQuery($response)['state'] ?? null);
        $code = $this->extractCode($response);
        $tokens = self::json($this->post('/oauth2/token', $this->tokenRequest($code, $verifier)));
        self::assertSame('openid', $tokens['scope'] ?? null, 'The scope is the object\'s, not the form\'s.');
    }

    /** One answer, whatever is wrong; the log says what. */
    public function testAnObjectThatDoesNotStandIsOneAnswer(): void
    {
        $this->keyedClient();
        $challenge = $this->makePkcePair()[1];
        $now = $this->clock()->now()->getTimestamp();
        $stranger = RequestObjectSigner::es256($this->signer->kid);

        $refusals = [
            'bad_signature' => $stranger->sign($this->claims($challenge)),
            'lifetime' => $this->signer->sign($this->claims($challenge, ['nbf' => $now - 7200, 'exp' => $now - 3600])),
            'audience' => $this->signer->sign($this->claims($challenge, ['aud' => 'https://elsewhere.test'])),
            'issuer' => $this->signer->sign($this->claims($challenge, ['iss' => 'someone-else'])),
            // RSA-OAEP (SHA-1) is no algorithm this server decrypts with.
            'decryption' => 'eyJhbGciOiJSU0EtT0FFUCJ9.a.b.c.d',
        ];
        foreach ($refusals as $reason => $object) {
            $response = $this->post('/oauth2/par', ['client_id' => self::TEST_CLIENT_ID, 'request' => $object]);

            self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode(), $reason);
            $error = self::json($response);
            self::assertSame('invalid_request_object', $error['error'] ?? null, $reason);
            self::assertSame('The request object is invalid.', $error['error_description'] ?? null, $reason);
            self::assertTrue($this->logger->hasRecordContaining($reason), 'The log names ' . $reason);
        }
    }

    /** A client with no keys has nothing to verify an object with. */
    public function testAClientWithoutKeysCannotSign(): void
    {
        $this->publicClient();

        $response = $this->post('/oauth2/par', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $this->object($this->makePkcePair()[1]),
        ]);

        self::assertSame('invalid_request_object', self::json($response)['error'] ?? null);
    }

    /** An object signed for one client is not another's request (RFC 9101 §6.3). */
    public function testAnObjectSentUnderAnotherClientIsRefused(): void
    {
        $this->keyedClient();
        $this->confidentialClient();

        $response = $this->post('/oauth2/par', [
            'client_id' => self::TEST_CONFIDENTIAL_CLIENT_ID,
            'client_secret' => self::TEST_CLIENT_SECRET,
            'request' => $this->object($this->makePkcePair()[1]),
        ]);

        self::assertSame('invalid_request_object', self::json($response)['error'] ?? null);
    }

    /** RFC 9126 §2.3: a client required to sign has its unsigned push refused. */
    public function testAClientRequiredToSignIsRefusedAnUnsignedPush(): void
    {
        $this->keyedClient(required: true);

        $response = $this->post('/oauth2/par', $this->authorizeParams($this->makePkcePair()[1]));

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode());
        self::assertSame('invalid_request', self::json($response)['error'] ?? null);
    }

    /** The redirect URI came unsigned: the refusal is shown, never sent there. */
    public function testAClientRequiredToSignIsRefusedAPlainRequestOnThePage(): void
    {
        $this->user();
        $this->keyedClient(required: true);
        $this->submitLogin();

        $response = $this->get('/oauth2/authorize', $this->authorizeParams($this->makePkcePair()[1]));

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode());
        self::assertSame('', $response->getHeaderLine('Location'));
    }

    /** A signed request held for the sign-in comes back signed, so its client is not refused its own request. */
    public function testASignedRequestResumedAfterSigningInStillCounts(): void
    {
        $this->user();
        $this->keyedClient(required: true);
        [$verifier, $challenge] = $this->makePkcePair();
        $pushed = $this->post('/oauth2/par', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $this->object($challenge, ['state' => 'resumed']),
        ]);

        $toLogin = $this->byReference(self::requestUri($pushed));
        self::assertStringStartsWith('/auth/login?state=', $toLogin->getHeaderLine('Location'));
        parse_str((string) parse_url($toLogin->getHeaderLine('Location'), PHP_URL_QUERY), $login);
        $signedIn = $this->submitLogin(state: (string) $login['state']);
        $response = $this->get($signedIn->getHeaderLine('Location'));

        self::assertSame('resumed', self::locationQuery($response)['state'] ?? null);
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->post('/oauth2/token', $this->tokenRequest($this->extractCode($response), $verifier))
                ->getStatusCode(),
        );
    }

    /**
     * A signed request object for the test client.
     *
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
        ], $this->clock()->now()->getTimestamp());
    }

    /** The public test client, holding the signer's key, and required to sign or not. */
    private function keyedClient(bool $required = false): Client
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

    private function byReference(string $requestUri): ResponseInterface
    {
        return $this->get('/oauth2/authorize', ['client_id' => self::TEST_CLIENT_ID, 'request_uri' => $requestUri]);
    }

    private static function requestUri(ResponseInterface $pushed): string
    {
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $pushed->getStatusCode(), (string) $pushed->getBody());
        $uri = self::json($pushed)['request_uri'] ?? null;
        self::assertIsString($uri);

        return $uri;
    }

    private function clock(): Clock
    {
        /** @var Clock $clock */
        $clock = $this->container()->get(Clock::class);

        return $clock;
    }
}
