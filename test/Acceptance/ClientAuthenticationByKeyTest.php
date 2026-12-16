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
use Clavia\Domain\Shared\Clock;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\RequestObjectSigner;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;
use Fig\Http\Message\RequestMethodInterface;

/**
 * `private_key_jwt` (OIDC Core §9, RFC 7523 §2.2; docs/design/multi-tenancy-organisations.md §5.6, #509): a client
 * proves itself with a JWT signed by a key it registered, at every endpoint that authenticates a client.
 */
final class ClientAuthenticationByKeyTest extends AcceptanceTestCase
{
    use MachineFixtures;
    use ManagementFixtures;

    private const string CLIENT = 'reports-backend';
    private const string ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    private RequestObjectSigner $key;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->key = RequestObjectSigner::es256('backend-key');
        $client = Client::register(
            ClientId::fromString(self::CLIENT),
            'Reports backend',
            ClientType::Confidential,
            ClientAuthMethod::PrivateKeyJwt,
            null,
            [],
            [GrantType::ClientCredentials],
            [],
            $this->container()->get(Clock::class)->now(),
            jwks: $this->key->jwks(),
        );
        $this->container()->get(ClientRepository::class)->save($client);
        $this->grantClient($client, $this->anApi(self::TEST_M2M_AUDIENCE, ['api:read']), 'api:read');
    }

    public function testAKeyAuthenticatesAtTheTokenEndpointAndCountsOnce(): void
    {
        $assertion = $this->assertion();

        $issued = $this->token(['client_assertion_type' => self::ASSERTION_TYPE, 'client_assertion' => $assertion]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $issued->getStatusCode(), (string) $issued->getBody());
        self::assertIsString(self::json($issued)['access_token'] ?? null);

        $replayed = $this->token(['client_assertion_type' => self::ASSERTION_TYPE, 'client_assertion' => $assertion]);
        self::assertInvalidClient($replayed);
        self::assertTrue($this->logger->hasRecordContaining('replayed'), 'The log says why; the client is not told.');
    }

    /** OIDC Core §9: the token endpoint's URL may be the audience, as the issuer may; nothing else. */
    public function testTheAudienceIsTheIssuerOrTheTokenEndpoint(): void
    {
        $issued = $this->token([
            'client_assertion_type' => self::ASSERTION_TYPE,
            'client_assertion' => $this->assertion(['aud' => 'https://auth.clavia.test/oauth2/token']),
        ]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $issued->getStatusCode(), (string) $issued->getBody());

        foreach (
            [
                ['aud' => ['https://auth.clavia.test']],
                ['aud' => 'https://auth.clavia.test/oauth2/par'],
                ['sub' => 'reports-worker'],
                ['exp' => time() + 3600],
            ] as $changed
        ) {
            $refused = $this->token([
                'client_assertion_type' => self::ASSERTION_TYPE,
                'client_assertion' => $this->assertion($changed),
            ]);
            self::assertInvalidClient($refused, (string) json_encode($changed));
        }
        $signedByAnother = RequestObjectSigner::es256('backend-key')->sign(
            $this->claims(),
            ['typ' => 'client-authentication+jwt'],
        );
        self::assertInvalidClient($this->token([
            'client_assertion_type' => self::ASSERTION_TYPE,
            'client_assertion' => $signedByAnother,
        ]));
    }

    /**
     * A signed request object (RFC 9101) crosses the browser when sent by value. Signed with the client's key, with
     * the issuer as audience, a `sub` and a `jti`, it would otherwise pass for the client's credential.
     */
    public function testASignedRequestObjectIsNeverTakenForTheClientsCredential(): void
    {
        $requestObject = $this->key->sign([
            'client_id' => self::CLIENT,
            'response_type' => 'code',
            'redirect_uri' => 'https://app.test/cb',
        ] + $this->claims(), ['typ' => null]);

        self::assertInvalidClient($this->token([
            'client_assertion_type' => self::ASSERTION_TYPE,
            'client_assertion' => $requestObject,
        ]));
        self::assertTrue($this->logger->hasRecordContaining('another_kind'));
    }

    /** One method per request (RFC 6749 §2.3): an assertion beside a secret, or of the wrong type, is no method. */
    public function testMethodsAreNeverMixed(): void
    {
        self::assertInvalidClient($this->token([
            'client_assertion_type' => self::ASSERTION_TYPE,
            'client_assertion' => $this->assertion(),
            'client_secret' => 'anything',
        ]));
        self::assertInvalidClient($this->token(
            ['client_assertion_type' => self::ASSERTION_TYPE, 'client_assertion' => $this->assertion()],
            [self::CLIENT, 'anything'],
        ));
        self::assertInvalidClient($this->token([
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:saml2-bearer',
            'client_assertion' => $this->assertion(),
        ]));
        self::assertInvalidClient($this->token([
            'client_assertion_type' => self::ASSERTION_TYPE,
            'client_assertion' => $this->assertion(),
            'client_id' => 'reports-worker',
        ]));

        // A client registered with a secret cannot switch to an assertion, whatever keys it holds.
        $this->m2mClient();
        $theirs = RequestObjectSigner::es256()->sign(
            ['iss' => self::TEST_M2M_CLIENT_ID, 'sub' => self::TEST_M2M_CLIENT_ID] + $this->claims(),
            ['typ' => 'client-authentication+jwt'],
        );
        self::assertInvalidClient($this->token([
            'client_assertion_type' => self::ASSERTION_TYPE,
            'client_assertion' => $theirs,
        ]));
    }

    public function testTheKeyAuthenticatesAtIntrospectionAndRevocationToo(): void
    {
        foreach (['/oauth2/introspect', '/oauth2/revoke'] as $endpoint) {
            $answer = $this->post($endpoint, [
                'token' => 'not-a-token-of-anybody',
                'client_assertion_type' => self::ASSERTION_TYPE,
                'client_assertion' => $this->assertion(),
            ]);
            self::assertSame(
                StatusCodeInterface::STATUS_OK,
                $answer->getStatusCode(),
                $endpoint . ' ' . (string) $answer->getBody(),
            );

            $refused = $this->post($endpoint, [
                'token' => 'not-a-token-of-anybody',
                'client_assertion_type' => self::ASSERTION_TYPE,
                'client_assertion' => $this->assertion(['aud' => 'https://auth.clavia.test' . $endpoint]),
            ]);
            self::assertInvalidClient($refused, $endpoint);
        }
    }

    /** RFC 9126 §2: at the PAR endpoint, an assertion may name that endpoint; past authentication, the push is judged. */
    public function testThePushedAuthorizationRequestEndpointAcceptsItsOwnUrl(): void
    {
        $pushed = $this->post('/oauth2/par', [
            'response_type' => 'code',
            'client_assertion_type' => self::ASSERTION_TYPE,
            'client_assertion' => $this->assertion(['aud' => 'https://auth.clavia.test/oauth2/par']),
        ]);

        $body = (string) $pushed->getBody();
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $pushed->getStatusCode(), $body);
        self::assertNotSame('invalid_client', self::json($pushed)['error'] ?? null, 'Authenticated; the push refused.');
    }

    /** An operator registers such a client with its keys, and it is given no secret (#509). */
    public function testTheManagementApiRegistersAClientByItsKeyWithoutASecret(): void
    {
        $this->adminToken();
        $client = [
            'name' => 'Reports worker',
            'client_type' => 'confidential',
            'token_endpoint_auth_method' => 'private_key_jwt',
            'grant_types' => ['client_credentials'],
            'redirect_uris' => [],
            'response_types' => [],
        ];

        $refused = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/clients', $client);
        self::assertSame(
            StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
            $refused->getStatusCode(),
            (string) $refused->getBody(),
        );

        $created = $this->api(
            RequestMethodInterface::METHOD_POST,
            '/api/v1/clients',
            $client + ['jwks' => $this->key->jwksArray()],
        );
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $created->getStatusCode(), (string) $created->getBody());
        $made = self::json($created);
        self::assertNull($made['client_secret'], 'Its key is its credential.');
        self::assertSame('private_key_jwt', $made['token_endpoint_auth_method']);
        $path = '/api/v1/clients/' . (string) $made['client_id'];

        // Back to a secret: only once it holds one.
        $toSecret = ['token_endpoint_auth_method' => 'client_secret_basic'];
        $withoutSecret = $this->api(RequestMethodInterface::METHOD_PATCH, $path, $toSecret);
        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $withoutSecret->getStatusCode());
        $rotated = $this->api(RequestMethodInterface::METHOD_POST, $path . '/rotate-secret');
        self::assertSame(StatusCodeInterface::STATUS_OK, $rotated->getStatusCode(), (string) $rotated->getBody());
        $moved = $this->api(RequestMethodInterface::METHOD_PATCH, $path, $toSecret);
        self::assertSame(StatusCodeInterface::STATUS_OK, $moved->getStatusCode(), (string) $moved->getBody());
    }

    /**
     * @param array<string, string>      $form
     * @param array{string, string}|null $basic
     */
    private function token(array $form, ?array $basic = null): ResponseInterface
    {
        return $this->post('/oauth2/token', $form + [
            'grant_type' => 'client_credentials',
            'audience' => self::TEST_M2M_AUDIENCE,
        ], $basic);
    }

    /** @param array<string, mixed> $changed */
    private function assertion(array $changed = []): string
    {
        return $this->key->sign($changed + $this->claims(), ['typ' => 'client-authentication+jwt']);
    }

    /** @return array<string, mixed> */
    private function claims(): array
    {
        return [
            'iss' => self::CLIENT,
            'sub' => self::CLIENT,
            'aud' => 'https://auth.clavia.test',
            'iat' => time(),
            'exp' => time() + 60,
            'jti' => bin2hex(random_bytes(8)),
        ];
    }

    private static function assertInvalidClient(ResponseInterface $response, string $message = ''): void
    {
        self::assertSame(
            StatusCodeInterface::STATUS_UNAUTHORIZED,
            $response->getStatusCode(),
            $message . ' ' . (string) $response->getBody(),
        );
        self::assertSame('invalid_client', self::json($response)['error'] ?? null, $message);
        $description = self::json($response)['error_description'] ?? null;
        self::assertSame('Client authentication failed.', $description, 'Nothing more.');
    }
}
