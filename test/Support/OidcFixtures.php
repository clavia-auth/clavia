<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support;

use Clavia\Domain\Shared\Base64Url;
use Fig\Http\Message\StatusCodeInterface;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWKSet;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;

/**
 * OpenID Connect flows for acceptance tests, and ID tokens checked the way a relying
 * party checks them: against the JWKS fetched over HTTP, never by reaching into storage.
 *
 * For a test case that also uses {@see OAuth2Fixtures}.
 */
trait OidcFixtures
{
    /**
     * Authorize, then redeem the code: the token response, decoded.
     *
     * @param array<string, string|null> $authorizeOverrides
     *
     * @return array<array-key, mixed>
     */
    protected function completeFlow(string $scope = 'openid email', array $authorizeOverrides = []): array
    {
        [$verifier, $challenge] = $this->makePkcePair();
        $code = $this->authorizeAndGetCode($challenge, ['scope' => $scope] + $authorizeOverrides);

        $response = $this->post('/oauth2/token', $this->tokenRequest($code, $verifier));
        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode(), (string) $response->getBody());

        return self::json($response);
    }

    /**
     * The published JWK Set, fetched as a relying party would.
     */
    protected function publishedKeySet(): JWKSet
    {
        /** @var array{keys: list<array<string, string>>} $document */
        $document = self::json($this->get('/oidc/jwks.json'));

        return JWKSet::createFromKeyData($document);
    }

    /**
     * Verify an ID token's RS256 signature against the published keys, then return its
     * protected header and claims. Fails the test when no published key verifies it.
     *
     * @return array{header: array<string, mixed>, claims: array<string, mixed>}
     */
    protected function verifiedIdToken(mixed $idToken): array
    {
        self::assertIsString($idToken, 'no ID token in the response');

        return $this->verifiedJwt($idToken);
    }

    /**
     * Verify any JWT this server signed — an ID token, a JWT access token — the way its
     * recipient does: RS256 against the published JWKS. Returns its protected header and
     * claims; fails the test when no published key verifies it.
     *
     * @return array{header: array<string, mixed>, claims: array<string, mixed>}
     */
    protected function verifiedJwt(string $jwt): array
    {
        $jws = new CompactSerializer()->unserialize($jwt);
        $verifier = new JWSVerifier(new AlgorithmManager([new RS256()]));
        self::assertTrue(
            $verifier->verify($jws, $this->publishedKeySet(), 0)->isVerified(),
            'the JWT does not verify against the published JWKS',
        );

        /** @var array<string, mixed> $claims */
        $claims = json_decode((string) $jws->getPayload(), true, flags: JSON_THROW_ON_ERROR);

        return ['header' => $jws->getSignature(0)->getProtectedHeader(), 'claims' => $claims];
    }

    /**
     * A JWK's `x5c` read as RFC 7517 §4.7 asks: one certificate, holding the JWK's own key, and self-signed
     * by it; its `x5t#S256` the SHA-256 of its DER (§4.9).
     *
     * @param array<array-key, mixed> $jwk
     *
     * @return string The certificate's DER.
     */
    protected static function assertCertifiesItsKey(array $jwk): string
    {
        $chain = $jwk['x5c'] ?? null;
        self::assertIsArray($chain, 'The key carries no certificate.');
        self::assertCount(1, $chain);
        $encoded = $chain[0] ?? null;
        self::assertIsString($encoded);
        $der = base64_decode($encoded, true);
        self::assertIsString($der);
        $pem = "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($der), 64, "\n")
            . "-----END CERTIFICATE-----\n";
        $held = openssl_pkey_get_public($pem);
        self::assertNotFalse($held);
        /** @var array{key: string, rsa: array{n: string, e: string}}|false $details */
        $details = openssl_pkey_get_details($held);
        self::assertIsArray($details);
        self::assertSame($jwk['n'] ?? null, Base64Url::encode(ltrim($details['rsa']['n'], "\0")));
        self::assertSame($jwk['e'] ?? null, Base64Url::encode(ltrim($details['rsa']['e'], "\0")));
        self::assertSame(1, openssl_x509_verify($pem, $details['key']), 'Signed by the key it holds.');
        self::assertSame(Base64Url::encode(hash('sha256', $der, true)), $jwk['x5t#S256'] ?? null);

        return $der;
    }
}
