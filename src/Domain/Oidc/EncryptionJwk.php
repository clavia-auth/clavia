<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Oidc;

use Clavia\Domain\Shared\Base64Url;
use Clavia\Domain\Shared\InvalidValue;

/**
 * The public half of an encryption key, as a JSON Web Key clients encrypt request objects to (RFC 7517 §4, with
 * `use: enc`; docs/design/encrypted-request-objects.md §2): an RSA key for RSA-OAEP-256 (RFC 7518 §4.3).
 *
 * It holds the public members and nothing else, by construction: there is no field a private member could travel
 * in. Its `kid` is its RFC 7638 thumbprint, as a signing key's is, so the JWKS names no backend and no reference.
 */
final readonly class EncryptionJwk
{
    /** The one key management algorithm this server decrypts with (RFC 7518 §4.3: RSAES-OAEP, SHA-256, MGF1-SHA-256). */
    public const string ALGORITHM = 'RSA-OAEP-256';

    /** RFC 7518 §6.3.2: what only a private RSA key has. */
    private const array PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'];

    /**
     * @param non-empty-string $kid
     * @param non-empty-string $n
     * @param non-empty-string $e
     */
    private function __construct(public string $kid, private string $n, private string $e)
    {
    }

    /**
     * Describe an RSA public key from its modulus and public exponent, unsigned big-endian bytes.
     *
     * @throws InvalidValue When either number is empty or zero.
     */
    public static function rsa(string $modulus, string $exponent): self
    {
        // RFC 7518 §6.3.1.1: the octets "MUST NOT be zero-padded".
        $modulus = ltrim($modulus, "\0");
        $exponent = ltrim($exponent, "\0");
        if ($modulus === '' || $exponent === '') {
            throw new InvalidValue('An RSA public key has a non-zero modulus and exponent.');
        }
        $n = Base64Url::encode($modulus);
        $e = Base64Url::encode($exponent);
        assert($n !== '' && $e !== '');

        return new self(self::thumbprint($n, $e), $n, $e);
    }

    /**
     * Read back a key published earlier.
     *
     * @param array<array-key, mixed> $jwk
     *
     * @throws InvalidValue When it is not an RSA encryption key for RSA-OAEP-256, carries a private member, or its
     *                      `kid` is not its thumbprint.
     */
    public static function fromArray(array $jwk): self
    {
        foreach (self::PRIVATE_MEMBERS as $member) {
            if (array_key_exists($member, $jwk)) {
                throw new InvalidValue(sprintf("A public JWK must not carry the private member '%s'.", $member));
            }
        }
        if (
            ($jwk['kty'] ?? null) !== 'RSA'
            || ($jwk['use'] ?? null) !== 'enc'
            || ($jwk['alg'] ?? null) !== self::ALGORITHM
        ) {
            throw new InvalidValue('A public JWK here is an RSA encryption key for RSA-OAEP-256.');
        }
        $n = $jwk['n'] ?? null;
        $e = $jwk['e'] ?? null;
        if (! is_string($n) || ! is_string($e)) {
            throw new InvalidValue("An RSA public JWK has string 'n' and 'e' members.");
        }
        $key = self::rsa(Base64Url::decode($n), Base64Url::decode($e));
        if (($jwk['kid'] ?? null) !== $key->kid) {
            throw new InvalidValue("A public JWK's 'kid' is its RFC 7638 thumbprint.");
        }

        return $key;
    }

    /** The modulus's size in bits. */
    public function bits(): int
    {
        $modulus = Base64Url::decode($this->n);

        return (strlen($modulus) - 1) * 8 + strlen(decbin(ord($modulus[0])));
    }

    /**
     * The JWK as published (RFC 7517 §4, RFC 7518 §6.3.1).
     *
     * @return array{kty: 'RSA', use: 'enc', alg: 'RSA-OAEP-256', kid: non-empty-string, n: non-empty-string,
     *               e: non-empty-string}
     */
    public function toArray(): array
    {
        return [
            'kty' => 'RSA',
            'use' => 'enc',
            'alg' => self::ALGORITHM,
            'kid' => $this->kid,
            'n' => $this->n,
            'e' => $this->e,
        ];
    }

    /** @return non-empty-string RFC 7638 §3: the SHA-256 of the required members, in order, base64url. */
    private static function thumbprint(string $n, string $e): string
    {
        $thumbprint = Base64Url::encode(hash('sha256', sprintf('{"e":"%s","kty":"RSA","n":"%s"}', $e, $n), true));
        assert($thumbprint !== '');

        return $thumbprint;
    }
}
