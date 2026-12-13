<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Application\Port\RequestObjectVerifier;
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectClaims;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectRefusal;
use Clavia\Domain\Shared\Base64Url;
use ClaviaTest\Support\RequestObjectSigner;
use Jose\Component\Core\JWK;
use PHPUnit\Framework\Attributes\Test;

/**
 * What every {@see RequestObjectVerifier} must do (RFC 9101 §6.2, RFC 8725 §3.1;
 * docs/design/signed-authorization-requests.md §8), on objects signed with real keys, and the attacks
 * on them. A double could pass it only by being the adapter again, so it runs against the adapter
 * alone, as the passkey verifier's contract does.
 */
trait RequestObjectVerifierContract
{
    abstract protected function verifier(): RequestObjectVerifier;

    #[Test]
    public function anObjectSignedByEachAcceptedAlgorithmVerifies(): void
    {
        foreach (
            [
                RequestObjectSigner::es256(),
                RequestObjectSigner::ed25519(),
                RequestObjectSigner::ed25519('edwards', 'EdDSA'),
                RequestObjectSigner::rs256(),
            ] as $signer
        ) {
            $claims = $this->verify($signer->sign(self::claims()), $signer->jwks());

            self::assertInstanceOf(RequestObjectClaims::class, $claims, $signer->algorithm);
            self::assertSame([['client_id', 'app'], ['redirect_uri', 'https://app.test/cb']], $claims->parameters());
        }
    }

    /** RFC 9101 §10.8 recommends the type; OpenID Connect Core's objects carry none. */
    #[Test]
    public function theTypeIsTheRequestObjectsOrAbsent(): void
    {
        $signer = RequestObjectSigner::es256();

        foreach (['oauth-authz-req+jwt', 'application/oauth-authz-req+jwt', 'OAUTH-AUTHZ-REQ+JWT', null] as $type) {
            $claims = $this->verify($signer->sign(self::claims(), ['typ' => $type]), $signer->jwks());
            self::assertInstanceOf(RequestObjectClaims::class, $claims, (string) $type);
        }
        foreach (['JWT', 'dpop+jwt', 'at+jwt', 'logout+jwt'] as $type) {
            self::assertSame(
                RequestObjectRefusal::Type,
                $this->verify($signer->sign(self::claims(), ['typ' => $type]), $signer->jwks()),
                $type,
            );
        }
    }

    /** Without a `kid`, the only key that suits the algorithm. */
    #[Test]
    public function anObjectNamingNoKeyIsVerifiedByTheOnlySuitableOne(): void
    {
        $ec = RequestObjectSigner::es256(null);
        $keys = ClientJwks::of([$ec->publicJwk(), RequestObjectSigner::ed25519()->publicJwk()]);

        self::assertInstanceOf(RequestObjectClaims::class, $this->verify($ec->sign(self::claims()), $keys));
    }

    /** Keys are never tried in turn: two that suit and no `kid` is no key. */
    #[Test]
    public function anObjectNamingNoKeyAmongSeveralSuitableOnesIsRefused(): void
    {
        $first = RequestObjectSigner::es256(null);
        $keys = ClientJwks::of([$first->publicJwk(), RequestObjectSigner::es256('other')->publicJwk()]);

        self::assertSame(RequestObjectRefusal::UnknownKey, $this->verify($first->sign(self::claims()), $keys));
    }

    #[Test]
    public function aKidNamingAnotherKeyOrNoneIsRefused(): void
    {
        $signer = RequestObjectSigner::es256('mine');
        $other = RequestObjectSigner::es256('theirs');
        $keys = ClientJwks::of([$signer->publicJwk(), $other->publicJwk()]);

        self::assertSame(
            RequestObjectRefusal::BadSignature,
            $this->verify($signer->sign(self::claims(), ['kid' => 'theirs']), $keys),
            'Signed by one key, claiming the other.',
        );
        self::assertSame(
            RequestObjectRefusal::UnknownKey,
            $this->verify($signer->sign(self::claims(), ['kid' => 'nobody']), $keys),
        );
    }

    /** RFC 8725 §3.1: the algorithm is one the key was made for, never what the header says. */
    #[Test]
    public function anAlgorithmForAnotherKeyTypeIsRefused(): void
    {
        $rsa = RequestObjectSigner::rs256();
        $ec = RequestObjectSigner::es256();

        // An ES256 object whose `kid` names the client's RSA key: that key verifies no ES256 signature.
        self::assertSame(
            RequestObjectRefusal::UnknownKey,
            $this->verify($ec->sign(self::claims(), ['kid' => $rsa->kid]), $rsa->jwks()),
        );
    }

    #[Test]
    public function anUnsignedObjectIsRefused(): void
    {
        $signer = RequestObjectSigner::es256();
        // RFC 7519 §6.1: an unsecured JWT, its signature empty.
        $unsigned = Base64Url::encode(json_encode(['alg' => 'none', 'kid' => $signer->kid], JSON_THROW_ON_ERROR))
            . '.' . Base64Url::encode(json_encode(self::claims(), JSON_THROW_ON_ERROR)) . '.';

        self::assertSame(RequestObjectRefusal::Algorithm, $this->verify($unsigned, $signer->jwks()));
    }

    /** The classic confusion: HMAC keyed with the public key, which anybody has. */
    #[Test]
    public function aMacKeyedWithThePublicKeyIsRefused(): void
    {
        $signer = RequestObjectSigner::rs256();
        $public = json_encode($signer->key->toPublic()->all(), JSON_THROW_ON_ERROR);

        $forged = $signer->signPayload(
            json_encode(self::claims(), JSON_THROW_ON_ERROR),
            ['alg' => 'HS256'],
            new JWK(['kty' => 'oct', 'k' => Base64Url::encode($public)]),
        );

        self::assertSame(RequestObjectRefusal::Algorithm, $this->verify($forged, $signer->jwks()));
    }

    /** PS256 costs a second to verify here: not accepted, so never verified. */
    #[Test]
    public function ps256IsRefusedBeforeAnyVerification(): void
    {
        $signer = RequestObjectSigner::rs256();

        self::assertSame(
            RequestObjectRefusal::Algorithm,
            $this->verify($signer->as('PS256')->sign(self::claims()), $signer->jwks()),
        );
    }

    /** A client that pinned its algorithm is held to it. */
    #[Test]
    public function anAlgorithmTheClientDidNotAllowIsRefused(): void
    {
        $signer = RequestObjectSigner::ed25519();

        self::assertSame(
            RequestObjectRefusal::Algorithm,
            $this->verifier()->verify($signer->sign(self::claims()), $signer->jwks(), [RequestObjectAlgorithm::EdDSA]),
        );
    }

    #[Test]
    public function aPayloadSwappedUnderASignatureIsRefused(): void
    {
        $signer = RequestObjectSigner::es256();
        [$header, , $signature] = explode('.', $signer->sign(self::claims()));
        $payload = Base64Url::encode(json_encode(
            ['redirect_uri' => 'https://evil.test/cb'] + self::claims(),
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
        ));

        self::assertSame(
            RequestObjectRefusal::BadSignature,
            $this->verify($header . '.' . $payload . '.' . $signature, $signer->jwks()),
        );
    }

    /** RFC 7519 §4: a decoder keeps one of two, so the object is refused rather than read either way. */
    #[Test]
    public function aMemberNamedTwiceIsRefused(): void
    {
        $signer = RequestObjectSigner::es256();
        $claims = substr(json_encode(self::claims(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), 0, -1);

        foreach (
            [
                $claims . ',"redirect_uri":"https://evil.test/cb"}',
                $claims . ',"redirect_uri":"https://evil.test/cb"}',
            ] as $payload
        ) {
            self::assertSame(
                RequestObjectRefusal::DuplicateMember,
                $this->verify($signer->signPayload($payload), $signer->jwks()),
            );
        }

        // The same name in two objects is two members.
        $nested = $claims . ',"x":{"redirect_uri":"nested"},"y":["redirect_uri"]}';
        self::assertInstanceOf(
            RequestObjectClaims::class,
            $this->verify($signer->signPayload($nested), $signer->jwks()),
        );
    }

    #[Test]
    public function aPayloadThatIsNoObjectIsRefused(): void
    {
        $signer = RequestObjectSigner::es256();

        foreach (['[1, 2]', '"request"', 'not json'] as $payload) {
            self::assertSame(
                RequestObjectRefusal::Malformed,
                $this->verify($signer->signPayload($payload), $signer->jwks()),
                $payload,
            );
        }
    }

    /** RFC 7515 §4.1.11: an extension this server would have to understand. */
    #[Test]
    public function aCriticalHeaderIsRefused(): void
    {
        $signer = RequestObjectSigner::es256();

        self::assertSame(
            RequestObjectRefusal::Malformed,
            $this->verify($signer->sign(self::claims(), ['crit' => ['exp'], 'exp' => 1]), $signer->jwks()),
        );
    }

    /** RFC 9101 §6.1: a JWE is opened before it comes here; the verifier reads a JWS, and nothing else. */
    #[Test]
    public function anEncryptedObjectIsNotRead(): void
    {
        self::assertSame(
            RequestObjectRefusal::Malformed,
            $this->verify('eyJhbGciOiJSU0EtT0FFUCJ9.a.b.c.d', RequestObjectSigner::es256()->jwks()),
        );
        self::assertSame(
            RequestObjectRefusal::Malformed,
            $this->verify('one.two', RequestObjectSigner::es256()->jwks()),
        );
    }

    private function verify(string $jws, ClientJwks $keys): RequestObjectClaims|RequestObjectRefusal
    {
        return $this->verifier()->verify($jws, $keys, RequestObjectAlgorithm::cases());
    }

    /** @return array<string, mixed> */
    private static function claims(): array
    {
        return ['client_id' => 'app', 'redirect_uri' => 'https://app.test/cb'];
    }
}
