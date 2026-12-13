<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Application\Oidc\Keys\GenerateEncryptionKeys;
use Clavia\Application\Oidc\Keys\RotateEncryptionKey;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\OAuth2\RequestObject\ContentEncryption;
use Clavia\Domain\OAuth2\RequestObject\EncryptionAlgorithm;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectEncryption;
use Clavia\Domain\Oidc\EncryptionJwk;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\LoginFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\RequestObjectEncrypter;
use ClaviaTest\Support\RequestObjectSigner;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * Request objects encrypted to this server (RFC 9101 §6.1; docs/design/encrypted-request-objects.md §5.2, #397):
 * pushed or by value, through a sign-in, the signed object inside is the request; a key retired within its grace
 * still opens one, and not after; what is not signed inside, or does not open, is one `invalid_request_object`; and an
 * address that keeps sending JWEs that do not open is refused them unread.
 */
final class EncryptedRequestObjectTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use LoginFixtures;

    private const string ISSUER = 'https://auth.clavia.test';

    private RequestObjectSigner $signer;
    private FrozenClock $clock;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->clock = $this->freezeClock();
        $this->signer = RequestObjectSigner::es256();
        ($this->service(GenerateEncryptionKeys::class))();
        $this->keyedClient();
    }

    public function testDiscoveryNamesTheEncryptionAlgorithms(): void
    {
        $document = self::json($this->get('/.well-known/openid-configuration'));

        self::assertSame(['RSA-OAEP-256'], $document['request_object_encryption_alg_values_supported'] ?? null);
        self::assertSame(
            ['A256GCM', 'A128GCM', 'A256CBC-HS512', 'A128CBC-HS256'],
            $document['request_object_encryption_enc_values_supported'] ?? null,
        );
    }

    public function testAnEncryptedPushYieldsACodeForTheSignedObjectInside(): void
    {
        $this->user();
        $this->submitLogin();
        [$verifier, $challenge] = $this->makePkcePair();

        $pushed = $this->post('/oauth2/par', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $this->encrypted($challenge, ['state' => 'encrypted']),
            'state' => 'outer',
        ]);

        $response = $this->byReference(self::requestUri($pushed));
        self::assertSame('encrypted', self::locationQuery($response)['state'] ?? null);
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->post('/oauth2/token', $this->tokenRequest($this->extractCode($response), $verifier))
                ->getStatusCode(),
        );
    }

    /** RFC 9101 §5.1: by value at the authorization endpoint, through a sign-in, resumed by reference. */
    public function testAnEncryptedObjectByValueSurvivesASignIn(): void
    {
        $this->user();
        [$verifier, $challenge] = $this->makePkcePair();

        $toLogin = $this->get('/oauth2/authorize', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $this->encrypted($challenge, ['state' => 'by-value'], ContentEncryption::A128CbcHs256),
        ]);

        self::assertStringStartsWith('/auth/login?state=', $toLogin->getHeaderLine('Location'));
        parse_str((string) parse_url($toLogin->getHeaderLine('Location'), PHP_URL_QUERY), $login);
        $signedIn = $this->submitLogin(state: (string) $login['state']);
        $resumed = $signedIn->getHeaderLine('Location');
        self::assertStringNotContainsString('request=', $resumed, 'Resumed by reference, never the object again.');
        $response = $this->get($resumed);
        self::assertSame('by-value', self::locationQuery($response)['state'] ?? null);
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->post('/oauth2/token', $this->tokenRequest($this->extractCode($response), $verifier))
                ->getStatusCode(),
        );
    }

    /** A client required to sign may send its signed object encrypted: it is still signed. */
    public function testAnEncryptedSignedObjectSatisfiesAClientRequiredToSign(): void
    {
        $this->keyedClient(required: true);

        $pushed = $this->post('/oauth2/par', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $this->encrypted($this->makePkcePair()[1]),
        ]);

        self::assertSame(StatusCodeInterface::STATUS_CREATED, $pushed->getStatusCode(), (string) $pushed->getBody());
    }

    /** Design §3: past any client's cached JWKS, a retired key still decrypts for its grace, and not after. */
    public function testAKeyRetiredWithinItsGraceStillOpensAndNotAfter(): void
    {
        // A client that cached the JWKS before the rotation keeps encrypting to the key it read.
        $cached = $this->published()[0];
        ($this->service(RotateEncryptionKey::class))();
        self::assertNotContains(
            $cached->kid,
            array_map(static fn (EncryptionJwk $key): string => $key->kid, $this->published()),
            'The key left the JWKS.',
        );

        $this->clock->advance(7 * 86_400 - 1);
        $within = $this->post('/oauth2/par', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $this->encrypted($this->makePkcePair()[1], to: $cached),
        ]);
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $within->getStatusCode(), (string) $within->getBody());

        $this->clock->advance(1);
        $after = $this->post('/oauth2/par', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $this->encrypted($this->makePkcePair()[1], to: $cached),
        ]);
        $this->assertInvalidRequestObject($after, 'decryption');
    }

    /** Registration §2: a client that declared what it encrypts with is held to it; `alg` alone means A128CBC-HS256. */
    public function testAClientIsHeldToWhatItDeclaredItEncryptsWith(): void
    {
        $this->pinEncryption(ContentEncryption::A256Gcm);
        $challenge = $this->makePkcePair()[1];

        $declared = $this->post('/oauth2/par', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $this->encrypted($challenge, encryption: ContentEncryption::A256Gcm),
        ]);
        $other = $this->post('/oauth2/par', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $this->encrypted($challenge, encryption: ContentEncryption::A128Gcm),
        ]);
        self::assertSame(
            StatusCodeInterface::STATUS_CREATED,
            $declared->getStatusCode(),
            (string) $declared->getBody(),
        );
        $this->assertInvalidRequestObject($other, 'decryption');

        $this->pinEncryption(null);
        $default = $this->post('/oauth2/par', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $this->encrypted($challenge, encryption: ContentEncryption::A128CbcHs256),
        ]);
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $default->getStatusCode(), (string) $default->getBody());
    }

    /** Encryption never stands in for a signature (design §7). */
    public function testAnEncryptedObjectThatIsNotSignedInsideIsRefused(): void
    {
        $unsigned = RequestObjectEncrypter::encrypt(
            (string) json_encode($this->claims($this->makePkcePair()[1])),
            $this->published()[0],
        );

        $response = $this->post('/oauth2/par', ['client_id' => self::TEST_CLIENT_ID, 'request' => $unsigned]);

        $this->assertInvalidRequestObject($response, 'unsigned');
    }

    /** By value, a refusal is shown on the page, never redirected: nothing in it was read yet. */
    public function testAnEncryptedObjectThatDoesNotOpenIsShownNotRedirected(): void
    {
        $forged = RequestObjectEncrypter::encrypt('a.b.c', $this->published()[0], header: ['kid' => 'unknown']);

        $response = $this->get('/oauth2/authorize', ['client_id' => self::TEST_CLIENT_ID, 'request' => $forged]);

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode());
        self::assertSame('', $response->getHeaderLine('Location'));
        self::assertTrue($this->logger->hasRecordContaining('decryption'));
    }

    /** Design §7: no key operation past the throttle; a signed object, which costs none, still counts. */
    public function testAnAddressThatKeepsSendingJwesThatDoNotOpenIsRefusedThemUnread(): void
    {
        // The keys and the client made in setUp() are kept: only the settings change.
        $this->boot(['CLAVIA_LOGIN_MAX_ATTEMPTS' => '2']);
        $this->clock = $this->freezeClock();
        $forged = RequestObjectEncrypter::encrypt('a.b.c', $this->published()[0], header: ['kid' => 'unknown']);
        foreach ([1, 2] as $attempt) {
            $this->post('/oauth2/par', ['client_id' => self::TEST_CLIENT_ID, 'request' => $forged]);
        }

        $honest = $this->post('/oauth2/par', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $this->encrypted($this->makePkcePair()[1]),
        ]);
        $this->assertInvalidRequestObject($honest, 'throttled');

        $signed = $this->post('/oauth2/par', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $this->signer->sign($this->claims($this->makePkcePair()[1])),
        ]);
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $signed->getStatusCode(), (string) $signed->getBody());

        // A counter of its own: a hostile page making its visitors send forged objects never locks them out of
        // signing in.
        $this->user();
        self::assertSame(
            StatusCodeInterface::STATUS_SEE_OTHER,
            $this->submitLogin()->getStatusCode(),
            'The person still signs in with a password.',
        );
    }

    private function assertInvalidRequestObject(ResponseInterface $response, string $reason): void
    {
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode(), $reason);
        $error = self::json($response);
        self::assertSame('invalid_request_object', $error['error'] ?? null, $reason);
        self::assertSame('The request object is invalid.', $error['error_description'] ?? null, $reason);
        self::assertTrue($this->logger->hasRecordContaining($reason), 'The log names ' . $reason);
    }

    /**
     * A signed request object for the test client, encrypted to the active encryption key the JWKS publishes.
     *
     * @param array<string, mixed> $with
     */
    private function encrypted(
        string $challenge,
        array $with = [],
        ContentEncryption $encryption = ContentEncryption::A256Gcm,
        ?EncryptionJwk $to = null,
    ): string {
        return RequestObjectEncrypter::encrypt(
            $this->signer->sign($this->claims($challenge, $with)),
            $to ?? $this->published()[0],
            $encryption,
            ['cty' => 'JWT'],
        );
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

    /** @return list<EncryptionJwk> The encryption keys of the JWKS, as a client reads them, the active key first. */
    private function published(): array
    {
        $keys = self::json($this->get('/oidc/jwks.json'))['keys'] ?? [];
        self::assertIsArray($keys);
        $published = [];
        /** @var mixed $key */
        foreach ($keys as $key) {
            if (is_array($key) && ($key['use'] ?? null) === 'enc') {
                $published[] = EncryptionJwk::fromArray($key);
            }
        }
        self::assertNotSame([], $published);

        return $published;
    }

    /** Declare that the test client encrypts with RSA-OAEP-256 and `$encryption` (null: the default). */
    private function pinEncryption(?ContentEncryption $encryption): void
    {
        $clients = $this->service(ClientRepository::class);
        $client = $clients->find(ClientId::fromString(self::TEST_CLIENT_ID));
        self::assertNotNull($client);
        $clients->save($client->withRequestObjectEncryption(
            RequestObjectEncryption::of(EncryptionAlgorithm::RsaOaep256, $encryption),
        ));
    }

    /** The public test client, holding the signer's key, and required to sign or not. */
    private function keyedClient(bool $required = false): void
    {
        $this->publicClient();
        $clients = $this->service(ClientRepository::class);
        $client = $clients->find(ClientId::fromString(self::TEST_CLIENT_ID));
        self::assertNotNull($client);
        $clients->save($client->withRequestObjects($this->signer->jwks(), null, $required));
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

    /**
     * @template T of object
     * @param class-string<T> $id
     * @return T
     */
    private function service(string $id): object
    {
        $service = $this->container()->get($id);
        self::assertInstanceOf($id, $service);

        return $service;
    }
}
