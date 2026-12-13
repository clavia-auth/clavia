<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Client;

use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use Clavia\Domain\Shared\Base64Url;
use Clavia\Domain\Shared\InvalidValue;

/**
 * One public key a client registered (RFC 7517 §4, RFC 7591 §2 `jwks`), which verifies what the
 * client signs: its request objects (RFC 9101; docs/design/signed-authorization-requests.md §4).
 *
 * Only the key types an accepted algorithm takes are kept ({@see RequestObjectAlgorithm}): an RSA
 * key of 2048 to 8192 bits, an EC key on P-256, an OKP key on Ed25519. A key carrying a private
 * member is refused, never stripped: its private half has left the client, which should be told
 * so and replace it. Of its members, only those a verification reads are kept (`kty`, `crv`, the
 * public parameters, `kid`, `use`, `key_ops`, `alg`); anything else, such as a certificate chain,
 * is dropped.
 *
 * The bounds are also bounds on work: the RSA exponent is at most four bytes and the modulus at
 * most 8192 bits, so no registered key makes one verification cost more than a millisecond.
 */
final readonly class ClientJwk
{
    /** RFC 7518 §6.2.2 and §6.3.2, RFC 7518 §6.4 (`k`), RFC 8037 §2 (`d`). */
    private const array PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

    private const int MIN_RSA_BITS = 2048;
    private const int MAX_RSA_BITS = 8192;
    private const int MAX_RSA_EXPONENT_BYTES = 4;
    private const int MAX_KID_LENGTH = 256;

    /** The size of a P-256 coordinate and of an Ed25519 public key, in bytes. */
    private const int CURVE_BYTES = 32;

    /**
     * @param array<string, string|list<string>> $members The members kept, sorted by name.
     */
    private function __construct(private array $members)
    {
    }

    /**
     * A key as the client registered it, its members by name.
     *
     * @param array<array-key, mixed> $jwk
     *
     * @throws InvalidValue When it is not a public key of a kind this server verifies with.
     */
    public static function fromArray(array $jwk): self
    {
        foreach (self::PRIVATE_MEMBERS as $member) {
            if (array_key_exists($member, $jwk)) {
                throw new InvalidValue(sprintf(
                    "A client key is public: it must not carry the private member '%s'. Replace the key, "
                    . 'since its private half has left the client.',
                    $member,
                ));
            }
        }

        /** @var array<string, string|list<string>> $members */
        $members = match ($jwk['kty'] ?? null) {
            'RSA' => ['kty' => 'RSA'] + self::rsa($jwk),
            'EC' => ['kty' => 'EC'] + self::curve($jwk, 'P-256', ['x', 'y']),
            'OKP' => ['kty' => 'OKP'] + self::curve($jwk, 'Ed25519', ['x']),
            default => throw new InvalidValue(
                'A client key is an RSA key, an EC key on P-256 or an OKP key on Ed25519.',
            ),
        };

        /** @var mixed $kid */
        $kid = $jwk['kid'] ?? null;
        if ($kid !== null) {
            if (! is_string($kid) || $kid === '' || strlen($kid) > self::MAX_KID_LENGTH) {
                throw new InvalidValue("A client key's 'kid' is a string of 1 to 256 bytes.");
            }
            $members['kid'] = $kid;
        }

        if (array_key_exists('use', $jwk)) {
            if ($jwk['use'] !== 'sig') {
                throw new InvalidValue("A client key's 'use' is 'sig': it verifies signatures.");
            }
            $members['use'] = 'sig';
        }

        if (array_key_exists('key_ops', $jwk)) {
            if ($jwk['key_ops'] !== ['verify']) {
                throw new InvalidValue("A client key's 'key_ops' is [\"verify\"]: it verifies signatures.");
            }
            $members['key_ops'] = ['verify'];
        }

        $key = new self($members);
        /** @var mixed $alg */
        $alg = $jwk['alg'] ?? null;
        if ($alg !== null) {
            $algorithm = is_string($alg) ? RequestObjectAlgorithm::tryFrom($alg) : null;
            if ($algorithm === null) {
                throw new InvalidValue(sprintf(
                    "A client key's 'alg' is one this server accepts: %s.",
                    implode(', ', RequestObjectAlgorithm::supported()),
                ));
            }
            if (! $key->isOfTypeFor($algorithm)) {
                throw new InvalidValue("A client key's 'alg' is one for its key type and curve.");
            }
            $members['alg'] = $algorithm->value;
            $key = new self($members);
        }

        return $key->sorted();
    }

    /** The key's id, when it has one. */
    public function kid(): ?string
    {
        $kid = $this->members['kid'] ?? null;

        return is_string($kid) ? $kid : null;
    }

    /**
     * Whether a signature by `$algorithm` may be verified with this key: the key is of the type and
     * on the curve the algorithm takes, and names no other algorithm (RFC 7517 §4.4).
     */
    public function suits(RequestObjectAlgorithm $algorithm): bool
    {
        $alg = $this->members['alg'] ?? null;

        return $this->isOfTypeFor($algorithm) && ($alg === null || $alg === $algorithm->value);
    }

    /**
     * The members kept, sorted by name, as they are stored and shown.
     *
     * @return array<string, string|list<string>>
     */
    public function toArray(): array
    {
        return $this->members;
    }

    private function isOfTypeFor(RequestObjectAlgorithm $algorithm): bool
    {
        return $this->members['kty'] === $algorithm->keyType()
            && ($this->members['crv'] ?? null) === $algorithm->curve();
    }

    private function sorted(): self
    {
        $members = $this->members;
        ksort($members, SORT_STRING);

        return new self($members);
    }

    /**
     * RFC 7518 §6.3.1: the modulus and the exponent, unsigned big-endian in as few bytes as they take.
     *
     * @param array<array-key, mixed> $jwk
     *
     * @return array<string, string>
     */
    private static function rsa(array $jwk): array
    {
        $modulus = self::bytes($jwk, 'n');
        $exponent = self::bytes($jwk, 'e');
        if ($modulus[0] === "\0" || $exponent[0] === "\0") {
            throw new InvalidValue("An RSA key's 'n' and 'e' have no leading zero byte (RFC 7518 §6.3.1).");
        }

        $bits = (strlen($modulus) - 1) * 8 + strlen(decbin(ord($modulus[0])));
        if ($bits < self::MIN_RSA_BITS || $bits > self::MAX_RSA_BITS) {
            throw new InvalidValue('An RSA client key has a modulus of 2048 to 8192 bits.');
        }
        $even = (ord($exponent[-1]) & 1) === 0;
        if (strlen($exponent) > self::MAX_RSA_EXPONENT_BYTES || $even || $exponent === "\1") {
            throw new InvalidValue(
                'An RSA client key has an odd public exponent of at most four bytes, such as 65537.',
            );
        }

        return ['n' => self::text($jwk, 'n'), 'e' => self::text($jwk, 'e')];
    }

    /**
     * An EC or OKP key: its curve, then each coordinate, of the curve's size.
     *
     * @param array<array-key, mixed> $jwk
     * @param list<string>            $coordinates
     *
     * @return array<string, string>
     */
    private static function curve(array $jwk, string $curve, array $coordinates): array
    {
        if (($jwk['crv'] ?? null) !== $curve) {
            throw new InvalidValue('A client key is an RSA key, an EC key on P-256 or an OKP key on Ed25519.');
        }

        $members = ['crv' => $curve];
        foreach ($coordinates as $coordinate) {
            if (strlen(self::bytes($jwk, $coordinate)) !== self::CURVE_BYTES) {
                throw new InvalidValue(sprintf("A %s key's '%s' is %d bytes.", $curve, $coordinate, self::CURVE_BYTES));
            }
            $members[$coordinate] = self::text($jwk, $coordinate);
        }

        return $members;
    }

    /**
     * A member that holds bytes, base64url without padding (RFC 7518 §2), decoded; never empty.
     *
     * @param array<array-key, mixed> $jwk
     *
     * @return non-empty-string
     */
    private static function bytes(array $jwk, string $member): string
    {
        try {
            $bytes = Base64Url::decode(self::text($jwk, $member));
        } catch (InvalidValue) {
            throw new InvalidValue(sprintf("A client key's '%s' is a base64url string.", $member));
        }

        return $bytes === '' ? throw new InvalidValue(sprintf("A client key's '%s' is empty.", $member)) : $bytes;
    }

    /**
     * A member that must be a non-empty string, as written.
     *
     * @param array<array-key, mixed> $jwk
     */
    private static function text(array $jwk, string $member): string
    {
        /** @var mixed $value */
        $value = $jwk[$member] ?? null;

        return is_string($value) && $value !== ''
            ? $value
            : throw new InvalidValue(sprintf("A client key's '%s' is a base64url string.", $member));
    }
}
