<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Application\Port\ClientAssertionVerifier;
use Clavia\Domain\Client\ClientAssertionRefusal;
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use Clavia\Domain\Shared\Base64Url;
use ClaviaTest\Support\RequestObjectSigner;
use Jose\Component\Core\JWK;
use PHPUnit\Framework\Attributes\Test;

/** A client assertion's signature (OIDC Core §9, RFC 7523 §2.2), its claims aside. */
trait ClientAssertionVerifierContract
{
    private const string ASSERTION_TYPE = 'client-authentication+jwt';

    abstract protected function verifier(): ClientAssertionVerifier;

    #[Test]
    public function anAssertionSignedByEachAcceptedAlgorithmVerifies(): void
    {
        foreach (
            [
                RequestObjectSigner::es256(),
                RequestObjectSigner::ed25519(),
                RequestObjectSigner::ed25519('edwards', 'EdDSA'),
                RequestObjectSigner::rs256(),
            ] as $signer
        ) {
            $assertion = $signer->sign(self::assertion(), ['typ' => self::ASSERTION_TYPE]);
            $claims = $this->verifyAssertion($assertion, $signer->jwks());

            self::assertIsArray($claims, $signer->algorithm);
            self::assertSame('reports-backend', $claims['iss'] ?? null);
        }
    }

    /** `draft-ietf-oauth-rfc7523bis`: its own type, or none; never another kind of JWT. */
    #[Test]
    public function theTypeIsTheAssertionsOrAbsent(): void
    {
        $signer = RequestObjectSigner::es256();

        $types = [self::ASSERTION_TYPE, 'application/client-authentication+jwt', 'CLIENT-AUTHENTICATION+JWT', null];
        foreach ($types as $type) {
            self::assertIsArray(
                $this->verifyAssertion($signer->sign(self::assertion(), ['typ' => $type]), $signer->jwks()),
                (string) $type,
            );
        }
        foreach (['JWT', 'oauth-authz-req+jwt', 'at+jwt', 'logout+jwt', 'dpop+jwt'] as $type) {
            self::assertSame(
                ClientAssertionRefusal::Type,
                $this->verifyAssertion($signer->sign(self::assertion(), ['typ' => $type]), $signer->jwks()),
                $type,
            );
        }
    }

    #[Test]
    public function anotherClientsKeyOrATamperedSignatureIsRefused(): void
    {
        $signer = RequestObjectSigner::es256('mine');
        $other = RequestObjectSigner::es256('mine');
        $assertion = $signer->sign(self::assertion(), ['typ' => self::ASSERTION_TYPE]);

        self::assertSame(ClientAssertionRefusal::BadSignature, $this->verifyAssertion($assertion, $other->jwks()));
        [$header, $payload, $signature] = explode('.', $assertion);
        $tampered = $header . '.' . Base64Url::encode(
            json_encode(['iss' => 'reports-worker'] + self::assertion(), JSON_THROW_ON_ERROR),
        ) . '.' . $signature;
        self::assertSame(ClientAssertionRefusal::BadSignature, $this->verifyAssertion($tampered, $signer->jwks()));
        self::assertSame(
            ClientAssertionRefusal::UnknownKey,
            $this->verifyAssertion(
                $signer->sign(self::assertion(), ['kid' => 'nobody', 'typ' => self::ASSERTION_TYPE]),
                $signer->jwks(),
            ),
        );
    }

    #[Test]
    public function anUnsignedAssertionOrAMacKeyedWithThePublicKeyIsRefused(): void
    {
        $signer = RequestObjectSigner::rs256();
        $unsigned = Base64Url::encode((string) json_encode(['alg' => 'none', 'kid' => $signer->kid]))
            . '.' . Base64Url::encode((string) json_encode(self::assertion())) . '.';
        self::assertSame(ClientAssertionRefusal::Algorithm, $this->verifyAssertion($unsigned, $signer->jwks()));

        $public = json_encode($signer->key->toPublic()->all(), JSON_THROW_ON_ERROR);
        $forged = $signer->signPayload(
            json_encode(self::assertion(), JSON_THROW_ON_ERROR),
            ['alg' => 'HS256', 'typ' => self::ASSERTION_TYPE],
            new JWK(['kty' => 'oct', 'k' => Base64Url::encode($public)]),
        );
        self::assertSame(ClientAssertionRefusal::Algorithm, $this->verifyAssertion($forged, $signer->jwks()));
    }

    #[Test]
    public function aPayloadNamingAMemberTwiceOrNoObjectIsRefused(): void
    {
        $signer = RequestObjectSigner::es256();
        $twice = '{"iss":"reports-backend","sub":"reports-backend","iss":"reports-worker"}';

        self::assertSame(
            ClientAssertionRefusal::DuplicateMember,
            $this->verifyAssertion($signer->signPayload($twice, ['typ' => self::ASSERTION_TYPE]), $signer->jwks()),
        );
        self::assertSame(ClientAssertionRefusal::Malformed, $this->verifyAssertion('not.a-jwt', $signer->jwks()));
    }

    /** @return array<string, mixed>|ClientAssertionRefusal */
    private function verifyAssertion(string $jws, ClientJwks $keys): array|ClientAssertionRefusal
    {
        return $this->verifier()->verify($jws, $keys, RequestObjectAlgorithm::cases());
    }

    /** @return array<string, mixed> */
    private static function assertion(): array
    {
        return [
            'iss' => 'reports-backend',
            'sub' => 'reports-backend',
            'aud' => 'https://auth.clavia.test',
            'exp' => 1_800_000_000,
            'jti' => 'jti-1',
        ];
    }
}
