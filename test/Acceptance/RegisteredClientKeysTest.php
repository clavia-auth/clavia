<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Adapter\Secondary\Http\OutboundUrlPolicy;
use Clavia\Application\Management\InitialAccessTokens\IssueInitialAccessToken;
use Clavia\Application\Management\InitialAccessTokens\NewInitialAccessToken;
use Clavia\Domain\Client\AccentColor;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\RequestObjectSigner;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * Keys in dynamic registration (RFC 7591 §2, RFC 7592; docs/design/signed-authorization-requests.md §2, #385): a
 * client registering itself registers the keys it signs its requests with, whoever let it in, and names a
 * `jwks_uri` only with an initial access token; the answers echo them, and an update replaces them.
 */
final class RegisteredClientKeysTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;

    private const string ISSUER = 'https://auth.clavia.test';
    private const array NATIVE_APP = [
        'client_name' => 'Acme Field',
        'token_endpoint_auth_method' => 'none',
        'redirect_uris' => ['http://127.0.0.1/callback'],
    ];

    private RequestObjectSigner $signer;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->signer = RequestObjectSigner::es256('field-1');
    }

    /** A self-registered client signs its requests with the key it registered, and must. */
    public function testAClientRegistersAKeyAndPushesASignedRequest(): void
    {
        $this->boot(['CLAVIA_CLIENT_REGISTRATION' => 'token']);

        $registered = $this->registerItself(self::NATIVE_APP + [
            'jwks' => $this->signer->jwksArray(),
            'request_object_signing_alg' => 'ES256',
            'require_signed_request_object' => true,
        ], $this->initialAccessToken());

        self::assertSame(
            StatusCodeInterface::STATUS_CREATED,
            $registered->getStatusCode(),
            (string) $registered->getBody(),
        );
        $client = self::json($registered);
        self::assertSame($this->signer->jwksArray(), $client['jwks'] ?? null, 'Echoed, RFC 7591 §3.2.1.');
        self::assertSame('ES256', $client['request_object_signing_alg'] ?? null);
        self::assertTrue($client['require_signed_request_object'] ?? null);
        $clientId = (string) $client['client_id'];

        $unsigned = $this->post('/oauth2/par', $this->authorizeParams($this->makePkcePair()[1], [
            'client_id' => $clientId,
            'redirect_uri' => 'http://127.0.0.1/callback',
        ]));
        $signed = $this->post('/oauth2/par', ['client_id' => $clientId, 'request' => $this->object($clientId)]);

        self::assertSame('invalid_request', self::json($unsigned)['error'] ?? null, 'Required to sign.');
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $signed->getStatusCode(), (string) $signed->getBody());
    }

    /** Registration §2: what it encrypts with, under either policy, echoed as registered. */
    public function testAClientDeclaresWhatItEncryptsWith(): void
    {
        $this->boot(['CLAVIA_CLIENT_REGISTRATION' => 'open']);

        $registered = $this->registerItself(self::NATIVE_APP + [
            'request_object_encryption_alg' => 'RSA-OAEP-256',
            'request_object_encryption_enc' => 'A128GCM',
        ], null);
        $alone = $this->registerItself(self::NATIVE_APP + ['request_object_encryption_enc' => 'A128GCM'], null);

        self::assertSame(
            StatusCodeInterface::STATUS_CREATED,
            $registered->getStatusCode(),
            (string) $registered->getBody(),
        );
        self::assertSame('RSA-OAEP-256', self::json($registered)['request_object_encryption_alg'] ?? null);
        self::assertSame('A128GCM', self::json($registered)['request_object_encryption_enc'] ?? null);
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $alone->getStatusCode());
        self::assertSame('invalid_client_metadata', self::json($alone)['error'] ?? null);
    }

    /** Keys bring no privilege: an anonymous registrant registers them too. */
    public function testAnOpenRegistrationTakesKeys(): void
    {
        $this->boot(['CLAVIA_CLIENT_REGISTRATION' => 'open']);

        $registered = $this->registerItself(self::NATIVE_APP + ['jwks' => $this->signer->jwksArray()], null);

        self::assertSame(
            StatusCodeInterface::STATUS_CREATED,
            $registered->getStatusCode(),
            (string) $registered->getBody(),
        );
        self::assertSame($this->signer->jwksArray(), self::json($registered)['jwks'] ?? null);
    }

    /** A `jwks_uri` makes this server fetch a URL: nobody vouches for an anonymous registrant. */
    public function testAnOpenRegistrationNamingAKeySetUrlIsRefused(): void
    {
        $this->boot(['CLAVIA_CLIENT_REGISTRATION' => 'open']);

        $refused = $this->registerItself(
            self::NATIVE_APP + ['jwks_uri' => 'https://keys.acme.example/jwks.json'],
            null,
        );

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $refused->getStatusCode());
        self::assertSame('invalid_client_metadata', self::json($refused)['error'] ?? null);
    }

    public function testAProtectedRegistrationNamesAKeySetUrl(): void
    {
        $this->boot(['CLAVIA_CLIENT_REGISTRATION' => 'token']);
        $this->container()->setService(
            OutboundUrlPolicy::class,
            new OutboundUrlPolicy(false, static fn (): array => ['93.184.216.34']),
        );

        $registered = $this->registerItself(self::NATIVE_APP + [
            'jwks_uri' => 'https://keys.acme.example/jwks.json',
        ], $this->initialAccessToken());

        self::assertSame(
            StatusCodeInterface::STATUS_CREATED,
            $registered->getStatusCode(),
            (string) $registered->getBody(),
        );
        self::assertSame('https://keys.acme.example/jwks.json', self::json($registered)['jwks_uri'] ?? null);
        self::assertArrayNotHasKey('jwks', self::json($registered));
    }

    /**
     * RFC 7592 §2.2: an update replaces the metadata, keys included, and keeps what is the operator's: the colour
     * an operator gave the client survives it.
     */
    public function testAnUpdateReplacesTheKeysAndKeepsTheOperatorsSettings(): void
    {
        $this->boot(['CLAVIA_CLIENT_REGISTRATION' => 'token']);
        $registered = self::json($this->registerItself(self::NATIVE_APP + [
            'jwks' => $this->signer->jwksArray(),
        ], $this->initialAccessToken()));
        $clients = $this->container()->get(ClientRepository::class);
        $id = ClientId::fromString((string) $registered['client_id']);
        $client = $clients->find($id);
        self::assertNotNull($client);
        $clients->save($client->withAccentColor(AccentColor::fromString('#0f766e')));
        $rotated = RequestObjectSigner::ed25519('field-2');

        $updated = $this->request(
            RequestMethodInterface::METHOD_PUT,
            '/oauth2/register/' . rawurlencode($id->value),
            [
                'Content-Type' => 'application/json',
                'Authorization' => 'Bearer ' . (string) $registered['registration_access_token'],
            ],
            body: (string) json_encode(self::NATIVE_APP + [
                'client_id' => $id->value,
                'jwks' => $rotated->jwksArray(),
            ]),
        );

        self::assertSame(StatusCodeInterface::STATUS_OK, $updated->getStatusCode(), (string) $updated->getBody());
        self::assertSame($rotated->jwksArray(), self::json($updated)['jwks'] ?? null);
        $after = $clients->find($id);
        self::assertSame('#0f766e', $after?->accentColor?->hex, 'The operator\'s colour is kept.');
    }

    private function object(string $clientId): string
    {
        return $this->signer->sign(RequestObjectSigner::claims($clientId, self::ISSUER, [
            'response_type' => 'code',
            'redirect_uri' => 'http://127.0.0.1/callback',
            'scope' => 'openid',
            'code_challenge' => $this->makePkcePair()[1],
            'code_challenge_method' => 'S256',
        ]));
    }

    /**
     * @param array<string, mixed> $metadata
     */
    private function registerItself(array $metadata, ?string $token): ResponseInterface
    {
        $headers = ['Content-Type' => 'application/json'];
        if ($token !== null) {
            $headers['Authorization'] = 'Bearer ' . $token;
        }

        return $this->request(
            RequestMethodInterface::METHOD_POST,
            '/oauth2/register',
            $headers,
            body: (string) json_encode($metadata),
        );
    }

    private function initialAccessToken(): string
    {
        return $this->container()->get(IssueInitialAccessToken::class)(
            new NewInitialAccessToken('Acme', 3600, 1),
        )->secret;
    }
}
