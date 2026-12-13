<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support;

use Clavia\Domain\Client\ClientJwk;
use Clavia\Domain\Client\ClientJwks;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\Ed25519;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\HS256;
use Jose\Component\Signature\Algorithm\PS256;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;

/**
 * A client that signs its authorization requests, for tests (RFC 9101): a real key pair, and request
 * objects signed with it as a relying-party library would make them, or broken on purpose.
 */
final class RequestObjectSigner
{
    private function __construct(
        public readonly JWK $key,
        public readonly string $algorithm,
        public readonly ?string $kid,
    ) {
    }

    public static function es256(?string $kid = 'es256-key'): self
    {
        return new self(new JWKFactory()->ec('P-256'), 'ES256', $kid);
    }

    public static function ed25519(?string $kid = 'ed25519-key', string $algorithm = 'Ed25519'): self
    {
        return new self(new JWKFactory()->okp('Ed25519'), $algorithm, $kid);
    }

    public static function rs256(?string $kid = 'rs256-key'): self
    {
        /** @var JWK|null $key RSA keys are slow to make: one for the whole run. */
        static $key = null;
        $key ??= new JWKFactory()->rsa(2048);

        return new self($key, 'RS256', $kid);
    }

    /** The same key, signing under another algorithm's name. */
    public function as(string $algorithm): self
    {
        return new self($this->key, $algorithm, $this->kid);
    }

    /** The public key as a client registers it: what `jwks` holds. */
    public function publicJwk(): ClientJwk
    {
        $members = array_intersect_key(
            $this->key->toPublic()->all(),
            array_flip(['kty', 'crv', 'n', 'e', 'x', 'y']),
        );

        return ClientJwk::fromArray($this->kid === null ? $members : $members + ['kid' => $this->kid]);
    }

    public function jwks(): ClientJwks
    {
        return ClientJwks::of([$this->publicJwk()]);
    }

    /** The public key set as JSON, for a Management API body. */
    public function jwksArray(): array
    {
        return $this->jwks()->toArray();
    }

    /**
     * The claims a well-made object carries for `$clientId` and `$issuer`, good from a minute ago for ten
     * minutes, over the request's own parameters.
     *
     * @param array<string, mixed> $parameters
     *
     * @return array<string, mixed>
     */
    public static function claims(string $clientId, string $issuer, array $parameters, ?int $now = null): array
    {
        $now ??= time();

        return [
            'iss' => $clientId,
            'aud' => $issuer,
            'client_id' => $clientId,
            'nbf' => $now - 60,
            'exp' => $now + 600,
            'iat' => $now,
            'jti' => bin2hex(random_bytes(8)),
        ] + $parameters;
    }

    /**
     * A request object carrying `$claims`. An entry of `$claims` or `$headers` set to null removes it.
     *
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $headers Laid over `{typ, alg, kid}`.
     */
    public function sign(array $claims, array $headers = []): string
    {
        $payload = json_encode(
            array_filter($claims, static fn (mixed $value): bool => $value !== null),
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
        );

        return $this->signPayload($payload, $headers);
    }

    /**
     * A request object whose payload is `$payload`, exactly as written: a duplicate member, or no object.
     *
     * @param array<string, mixed> $headers
     */
    public function signPayload(string $payload, array $headers = [], ?JWK $with = null): string
    {
        $header = array_filter(
            $headers + ['typ' => 'oauth-authz-req+jwt', 'alg' => $this->algorithm, 'kid' => $this->kid],
            static fn (mixed $value): bool => $value !== null,
        );
        $algorithms = [
            new ES256(), new Ed25519(), new EdDsaSigner(), new RS256(), new PS256(), new HS256(),
        ];

        $jws = new JWSBuilder(new AlgorithmManager($algorithms))
            ->withPayload($payload)
            ->addSignature($with ?? $this->key, $header)
            ->build();

        return new CompactSerializer()->serialize($jws, 0);
    }
}
