<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\Jose;

use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use JsonException;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\Ed25519;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWS;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Throwable;

/**
 * A JWT a client signed with a key it registered, read the one way both kinds are read: a request object (RFC 9101)
 * and a client assertion (RFC 7523). A compact JWS with one signature and no `crit`; its `typ` one of the kind's,
 * or absent; its `alg` one allowed; the key {@see ClientJwks::keyFor()} picks by `kid` and that algorithm, never
 * keys tried in turn; the signature; then a payload that is a JSON object naming no member twice.
 *
 * Each check that fails is named by the reason both kinds' refusals share: `malformed`, `type`, `algorithm`,
 * `unknown_key`, `bad_signature`, `duplicate_member`.
 */
final class SignedClientJwt
{
    private function __construct()
    {
    }

    /**
     * @param list<string>                           $types   The kind's explicit types, lower-case.
     * @param non-empty-list<RequestObjectAlgorithm> $allowed
     *
     * @return array<string, mixed>|'malformed'|'type'|'algorithm'|'unknown_key'|'bad_signature'|'duplicate_member'
     */
    public static function read(string $jws, ClientJwks $keys, array $allowed, array $types): array|string
    {
        if (substr_count($jws, '.') !== 2) {
            return 'malformed';
        }
        try {
            $object = new CompactSerializer()->unserialize($jws);
        } catch (Throwable) {
            return 'malformed';
        }
        if ($object->countSignatures() !== 1) {
            return 'malformed';
        }
        $header = $object->getSignature(0)->getProtectedHeader();
        if (array_key_exists('crit', $header)) {
            // RFC 7515 §4.1.11: an extension this server would have to understand, and understands none.
            return 'malformed';
        }

        /** @var mixed $type */
        $type = $header['typ'] ?? null;
        if ($type !== null && ! (is_string($type) && in_array(strtolower($type), $types, true))) {
            return 'type';
        }

        /** @var mixed $alg */
        $alg = $header['alg'] ?? null;
        $algorithm = is_string($alg) ? RequestObjectAlgorithm::tryFrom($alg) : null;
        if ($algorithm === null || ! in_array($algorithm, $allowed, true)) {
            return 'algorithm';
        }

        /** @var mixed $kid */
        $kid = $header['kid'] ?? null;
        if ($kid !== null && ! is_string($kid)) {
            return 'unknown_key';
        }
        $key = $keys->keyFor($kid, $algorithm);
        if ($key === null) {
            return 'unknown_key';
        }
        if (! self::verifies($object, new JWK($key->toArray()), $algorithm)) {
            return 'bad_signature';
        }

        return self::claims((string) $object->getPayload());
    }

    private static function verifies(JWS $object, JWK $key, RequestObjectAlgorithm $algorithm): bool
    {
        try {
            return new JWSVerifier(new AlgorithmManager([self::algorithm($algorithm)]))
                ->verifyWithKey($object, $key, 0);
        } catch (Throwable) {
            // A key or a signature the library cannot use: nothing verified.
            return false;
        }
    }

    private static function algorithm(RequestObjectAlgorithm $algorithm): ES256|Ed25519|PolymorphicEdDsa|RS256
    {
        return match ($algorithm) {
            RequestObjectAlgorithm::ES256 => new ES256(),
            RequestObjectAlgorithm::Ed25519 => new Ed25519(),
            // Both Edwards names take only an Ed25519 key here: the key was registered so.
            RequestObjectAlgorithm::EdDSA => new PolymorphicEdDsa(),
            RequestObjectAlgorithm::RS256 => new RS256(),
        };
    }

    /** @return array<string, mixed>|'malformed'|'duplicate_member' */
    private static function claims(string $payload): array|string
    {
        if (JsonMembers::namedTwice($payload)) {
            return 'duplicate_member';
        }
        try {
            /** @var mixed $claims */
            $claims = json_decode($payload, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return 'malformed';
        }
        if (! is_array($claims) || ($claims !== [] && array_is_list($claims))) {
            return 'malformed';
        }

        /** @var array<string, mixed> JSON members are named by strings, whatever PHP made of digits. */
        return array_combine(array_map(strval(...), array_keys($claims)), array_values($claims));
    }
}
