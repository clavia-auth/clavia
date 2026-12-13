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
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * The public keys a client registers through the Management API (RFC 7591 §2 `jwks`,
 * docs/design/signed-authorization-requests.md §5.1, #381): read, replaced and removed, every key
 * refused pointed at, and nothing private ever kept.
 */
final class ClientKeysTest extends AcceptanceTestCase
{
    use MachineFixtures;
    use ManagementFixtures;

    private const string CLIENTS = '/api/v1/clients';

    /** RFC 7517 Appendix A.1: a public P-256 key. */
    private const array EC_KEY = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => 'MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4',
        'y' => '4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM',
        'kid' => 'reports-1',
        'use' => 'sig',
    ];

    /** RFC 8037 Appendix A.2: a public Ed25519 key. */
    private const array OKP_KEY = [
        'kty' => 'OKP',
        'crv' => 'Ed25519',
        'x' => '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
        'kid' => 'reports-2',
    ];

    public function testAClientHasNoKeysUntilItRegistersSome(): void
    {
        $this->adminToken();

        $created = self::document($this->api(RequestMethodInterface::METHOD_POST, self::CLIENTS, self::app()));

        self::assertNull($created['jwks']);
        self::assertNull($created['request_object_signing_alg']);
        self::assertFalse($created['require_signed_request_object']);
    }

    public function testKeysAreRegisteredReadAndShownAsKept(): void
    {
        $this->adminToken();

        $created = $this->api(RequestMethodInterface::METHOD_POST, self::CLIENTS, self::app() + [
            'jwks' => ['keys' => [self::EC_KEY + ['x5c' => ['MIIBkTCB+wIJAKHBfpegPjMCMA0GCSqGSIb3DQEBCwUA']]]],
            'request_object_signing_alg' => 'ES256',
        ]);

        self::assertSame(StatusCodeInterface::STATUS_CREATED, $created->getStatusCode(), (string) $created->getBody());
        $path = self::CLIENTS . '/' . rawurlencode((string) self::document($created)['client_id']);
        $read = self::document($this->api(RequestMethodInterface::METHOD_GET, $path));
        // Only what a verification reads is kept, sorted by name: the certificate chain is dropped.
        $expected = self::EC_KEY;
        ksort($expected);
        self::assertSame(['keys' => [$expected]], $read['jwks']);
        self::assertSame('ES256', $read['request_object_signing_alg']);
    }

    public function testKeysAreReplacedThenRemovedAndTheTrailSaysSo(): void
    {
        $this->adminToken();
        $path = $this->created(['jwks' => ['keys' => [self::EC_KEY]]]);

        $replaced = $this->api(RequestMethodInterface::METHOD_PATCH, $path, [
            'jwks' => ['keys' => [self::OKP_KEY]],
            'request_object_signing_alg' => 'Ed25519',
        ]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $replaced->getStatusCode(), (string) $replaced->getBody());
        $jwks = self::document($replaced)['jwks'];
        self::assertIsArray($jwks);
        self::assertIsArray($jwks['keys']);
        self::assertSame(['reports-2'], array_column($jwks['keys'], 'kid'));

        $removed = self::document($this->api(RequestMethodInterface::METHOD_PATCH, $path, [
            'jwks' => null,
            'request_object_signing_alg' => null,
        ]));
        self::assertNull($removed['jwks']);
        self::assertNull($removed['request_object_signing_alg']);

        $events = self::document($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/audit-events', query: [
            'type' => 'client.updated',
        ]));
        self::assertIsArray($events['items']);
        $latest = $events['items'][0];
        self::assertIsArray($latest);
        self::assertSame(['jwks', 'request_object_signing_alg'], $latest['details']['fields'] ?? null);
        self::assertStringNotContainsString(self::OKP_KEY['x'], json_encode($events, JSON_THROW_ON_ERROR));
    }

    /** A private member is refused, never stripped, and the answer repeats nothing of the key. */
    public function testAKeyCarryingItsPrivateHalfIsRefusedAndPointedAt(): void
    {
        $this->adminToken();
        $secret = 'VFCZ7OuPpPVrUGUOh9GpIjWQBVTTW-kuQpT8EWKqgXA';
        $before = $this->clientCount();

        $refused = $this->api(RequestMethodInterface::METHOD_POST, self::CLIENTS, self::app() + [
            'jwks' => ['keys' => [self::OKP_KEY, self::EC_KEY + ['d' => $secret]]],
        ]);

        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $refused->getStatusCode());
        $errors = self::errors($refused);
        self::assertSame('/jwks/keys/1', $errors[0]['pointer'] ?? null);
        self::assertStringContainsString("private member 'd'", (string) ($errors[0]['detail'] ?? ''));
        self::assertStringNotContainsString($secret, (string) $refused->getBody());
        self::assertSame($before, $this->clientCount(), 'Nothing registered.');
    }

    public function testEveryKeyRefusedIsPointedAt(): void
    {
        $this->adminToken();
        $path = $this->created();

        $refused = $this->api(RequestMethodInterface::METHOD_PATCH, $path, ['jwks' => ['keys' => [
            self::EC_KEY + ['p' => '2rnSOV4hKSN8sS4CgcQHFbs08XboFDqKum3sc4h3GRxrTmQdl1ZK9uw'],
            self::OKP_KEY,
            // An RSA modulus of three bytes.
            ['kty' => 'RSA', 'n' => 'AQAB', 'e' => 'AQAB'],
        ]]]);

        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $refused->getStatusCode());
        self::assertSame(
            ['/jwks/keys/0', '/jwks/keys/2'],
            array_column(self::errors($refused), 'pointer'),
        );
    }

    public function testASetRefusedAsAWholeIsPointedAtJwks(): void
    {
        $this->adminToken();

        $refused = $this->api(RequestMethodInterface::METHOD_POST, self::CLIENTS, self::app() + [
            'jwks' => ['keys' => [self::EC_KEY, ['kid' => 'reports-1'] + self::OKP_KEY]],
        ]);

        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $refused->getStatusCode());
        self::assertSame('/jwks', self::errors($refused)[0]['pointer'] ?? null);
    }

    /** A symmetric key is no key type the contract knows: a request built wrong. */
    public function testASymmetricKeyIsARequestBuiltWrong(): void
    {
        $this->adminToken();

        $refused = $this->api(RequestMethodInterface::METHOD_POST, self::CLIENTS, self::app() + [
            'jwks' => ['keys' => [['kty' => 'oct', 'k' => 'c2VjcmV0']]],
        ]);

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $refused->getStatusCode());
    }

    /** RFC 8725 §3.1: the algorithm pinned is one a key can verify. */
    public function testThePinnedAlgorithmMustSuitAKey(): void
    {
        $this->adminToken();
        $path = $this->created(['jwks' => ['keys' => [self::EC_KEY]]]);

        $refused = $this->api(RequestMethodInterface::METHOD_PATCH, $path, ['request_object_signing_alg' => 'RS256']);

        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $refused->getStatusCode());
        $read = self::document($this->api(RequestMethodInterface::METHOD_GET, $path));
        self::assertNull($read['request_object_signing_alg']);
    }

    /** OpenID Connect Dynamic Client Registration §2: what a client encrypts its request objects with. */
    public function testWhatAClientEncryptsWithIsDeclaredReadAndCleared(): void
    {
        $this->adminToken();
        $created = self::document($this->api(RequestMethodInterface::METHOD_POST, self::CLIENTS, self::app() + [
            'request_object_encryption_alg' => 'RSA-OAEP-256',
            'request_object_encryption_enc' => 'A256GCM',
        ]));
        self::assertSame('RSA-OAEP-256', $created['request_object_encryption_alg']);
        self::assertSame('A256GCM', $created['request_object_encryption_enc']);
        $path = self::CLIENTS . '/' . rawurlencode((string) $created['client_id']);

        $changed = $this->api(RequestMethodInterface::METHOD_PATCH, $path, ['request_object_encryption_enc' => null]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $changed->getStatusCode(), (string) $changed->getBody());
        $read = self::document($this->api(RequestMethodInterface::METHOD_GET, $path));
        self::assertSame('RSA-OAEP-256', $read['request_object_encryption_alg'], 'The algorithm stays.');
        self::assertNull($read['request_object_encryption_enc'], 'Shown as declared: the default is not stored.');

        $cleared = $this->api(RequestMethodInterface::METHOD_PATCH, $path, ['request_object_encryption_alg' => null]);
        self::assertNull(self::document($cleared)['request_object_encryption_alg']);
    }

    /** §2: an `enc` goes with an `alg`, whether sent alone or left behind by removing the `alg`. */
    public function testAContentEncryptionWithoutItsAlgorithmIsRefusedAndPointedAt(): void
    {
        $this->adminToken();
        $alone = $this->api(RequestMethodInterface::METHOD_POST, self::CLIENTS, self::app() + [
            'request_object_encryption_enc' => 'A256GCM',
        ]);
        $path = $this->created([
            'request_object_encryption_alg' => 'RSA-OAEP-256',
            'request_object_encryption_enc' => 'A256GCM',
        ]);
        $leftBehind = $this->api(
            RequestMethodInterface::METHOD_PATCH,
            $path,
            ['request_object_encryption_alg' => null],
        );

        foreach ([$alone, $leftBehind] as $refused) {
            self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $refused->getStatusCode());
            self::assertSame(
                '/request_object_encryption_enc',
                self::document($refused)['errors'][0]['pointer'] ?? null,
            );
        }
        self::assertSame(
            'RSA-OAEP-256',
            self::document($this->api(RequestMethodInterface::METHOD_GET, $path))['request_object_encryption_alg'],
        );
    }

    /** RFC 9101 §10.5: a client with keys can be required to sign its requests. */
    public function testAClientWithKeysCanBeRequiredToSign(): void
    {
        $this->adminToken();
        $path = $this->created(['jwks' => ['keys' => [self::EC_KEY]]]);

        $patched = $this->api(RequestMethodInterface::METHOD_PATCH, $path, ['require_signed_request_object' => true]);

        self::assertSame(StatusCodeInterface::STATUS_OK, $patched->getStatusCode(), (string) $patched->getBody());
        self::assertTrue(self::document($patched)['require_signed_request_object']);
    }

    /** A client that must sign, with nothing to verify its signature with, could never sign in. */
    public function testRequiringSignedRequestsNeedsKeys(): void
    {
        $this->adminToken();
        $path = $this->created();
        $keyed = $this->created(['jwks' => ['keys' => [self::EC_KEY]], 'require_signed_request_object' => true]);

        $patched = $this->api(RequestMethodInterface::METHOD_PATCH, $path, ['require_signed_request_object' => true]);
        $created = $this->api(RequestMethodInterface::METHOD_POST, self::CLIENTS, self::app() + [
            'require_signed_request_object' => true,
        ]);
        $removed = $this->api(RequestMethodInterface::METHOD_PATCH, $keyed, ['jwks' => null]);

        foreach ([$patched, $created, $removed] as $refused) {
            self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $refused->getStatusCode());
            $pointer = self::errors($refused)[0]['pointer'] ?? null;
            self::assertSame('/require_signed_request_object', $pointer);
        }
        $read = self::document($this->api(RequestMethodInterface::METHOD_GET, $path));
        self::assertFalse($read['require_signed_request_object']);
    }

    private function clientCount(): int
    {
        $total = self::document($this->api(RequestMethodInterface::METHOD_GET, self::CLIENTS))['total'] ?? null;
        self::assertIsInt($total);

        return $total;
    }

    /**
     * The problem document's `errors`.
     *
     * @return list<array<array-key, mixed>>
     */
    private static function errors(ResponseInterface $response): array
    {
        $errors = self::document($response)['errors'] ?? null;
        self::assertIsArray($errors);

        /** @var list<array<array-key, mixed>> $errors */
        return $errors;
    }

    /** RFC 7591 §2: keys published at a URL instead, never beside registered ones. */
    public function testAKeySetUrlIsRegisteredAndReplacesHeldKeys(): void
    {
        $this->adminToken();
        $this->resolveEverywhereButTheNetwork();
        $path = $this->created(['jwks' => ['keys' => [self::EC_KEY]]]);

        $published = $this->api(RequestMethodInterface::METHOD_PATCH, $path, [
            'jwks_uri' => 'https://keys.reports.example/jwks.json',
            'require_signed_request_object' => true,
        ]);

        self::assertSame(StatusCodeInterface::STATUS_OK, $published->getStatusCode(), (string) $published->getBody());
        $read = self::document($this->api(RequestMethodInterface::METHOD_GET, $path));
        self::assertSame('https://keys.reports.example/jwks.json', $read['jwks_uri']);
        self::assertNull($read['jwks'], 'Setting one removes the other.');
        self::assertTrue($read['require_signed_request_object'], 'Published keys are keys enough.');

        $held = self::document($this->api(RequestMethodInterface::METHOD_PATCH, $path, [
            'jwks' => ['keys' => [self::EC_KEY]],
        ]));
        self::assertNull($held['jwks_uri'], 'And the other way round.');
    }

    public function testAKeySetUrlIsRefusedBesideHeldKeysOrInsideTheNetwork(): void
    {
        $this->adminToken();
        $this->resolveEverywhereButTheNetwork();

        $both = $this->api(RequestMethodInterface::METHOD_POST, self::CLIENTS, self::app() + [
            'jwks' => ['keys' => [self::EC_KEY]],
            'jwks_uri' => 'https://keys.reports.example/jwks.json',
        ]);
        $inside = $this->api(RequestMethodInterface::METHOD_POST, self::CLIENTS, self::app() + [
            'jwks_uri' => 'https://10.0.0.7/jwks.json',
        ]);

        foreach ([$both, $inside] as $refused) {
            self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $refused->getStatusCode());
            self::assertSame('/jwks_uri', self::errors($refused)[0]['pointer'] ?? null);
        }
        self::assertStringNotContainsString('10.0.0.7', (string) $inside->getBody());
    }

    /** Names resolve to a public address, as in OidcConnectionTest; an address in a URL is checked as written. */
    private function resolveEverywhereButTheNetwork(): void
    {
        $this->container()->setService(
            OutboundUrlPolicy::class,
            new OutboundUrlPolicy(false, static fn (): array => ['93.184.216.34']),
        );
    }

    /**
     * @param array<string, mixed> $with
     */
    private function created(array $with = []): string
    {
        $created = $this->api(RequestMethodInterface::METHOD_POST, self::CLIENTS, self::app() + $with);
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $created->getStatusCode(), (string) $created->getBody());

        return self::CLIENTS . '/' . rawurlencode((string) self::document($created)['client_id']);
    }

    /** @return array<string, mixed> */
    private static function app(): array
    {
        return [
            'name' => 'Acme Reports',
            'client_type' => 'confidential',
            'redirect_uris' => ['https://reports.test/cb'],
            'grant_types' => ['authorization_code'],
            'response_types' => ['code'],
        ];
    }
}
