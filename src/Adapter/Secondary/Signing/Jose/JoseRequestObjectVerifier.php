<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\Jose;

use Clavia\Application\Port\RequestObjectVerifier;
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectClaims;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectRefusal;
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
 * {@see RequestObjectVerifier} on `web-token/jwt-library` (RFC 9101 §6.2, RFC 8725 §3.1): verification
 * only, the library's allowed use here.
 *
 * The order is fixed so that a forgery costs one signature check at most: the header is read (`typ`,
 * `alg` among those allowed, no `crit`), the key picked from the client's own by `kid` and algorithm
 * (never tried in turn), then the signature checked, and only then the payload read. Only the
 * algorithms of {@see RequestObjectAlgorithm} exist here: `none`, MACs and PS256 are not refused, they
 * are absent. The algorithm is the header's only once it is one the key was registered for.
 *
 * The payload must name no member twice (RFC 7519 §4): PHP's decoder keeps the last of two, so a second
 * `redirect_uri` could hide behind the first in whatever reads the object differently.
 */
final readonly class JoseRequestObjectVerifier implements RequestObjectVerifier
{
    /** RFC 9101 §10.8: the explicit type, which RFC 7515 §4.1.9 lets omit its `application/` prefix. */
    private const array TYPES = ['oauth-authz-req+jwt', 'application/oauth-authz-req+jwt'];

    #[\Override]
    public function verify(string $jws, ClientJwks $keys, array $allowed): RequestObjectClaims|RequestObjectRefusal
    {
        $parts = substr_count($jws, '.');
        if ($parts === 4) {
            return RequestObjectRefusal::Encrypted;
        }
        if ($parts !== 2) {
            return RequestObjectRefusal::Malformed;
        }

        try {
            $object = new CompactSerializer()->unserialize($jws);
        } catch (Throwable) {
            return RequestObjectRefusal::Malformed;
        }
        if ($object->countSignatures() !== 1) {
            return RequestObjectRefusal::Malformed;
        }
        $header = $object->getSignature(0)->getProtectedHeader();
        if (array_key_exists('crit', $header)) {
            // RFC 7515 §4.1.11: an extension this server would have to understand, and understands none.
            return RequestObjectRefusal::Malformed;
        }

        /** @var mixed $type */
        $type = $header['typ'] ?? null;
        if ($type !== null && ! (is_string($type) && in_array(strtolower($type), self::TYPES, true))) {
            return RequestObjectRefusal::Type;
        }

        /** @var mixed $alg */
        $alg = $header['alg'] ?? null;
        $algorithm = is_string($alg) ? RequestObjectAlgorithm::tryFrom($alg) : null;
        if ($algorithm === null || ! in_array($algorithm, $allowed, true)) {
            return RequestObjectRefusal::Algorithm;
        }

        /** @var mixed $kid */
        $kid = $header['kid'] ?? null;
        if ($kid !== null && ! is_string($kid)) {
            return RequestObjectRefusal::UnknownKey;
        }
        $key = $keys->keyFor($kid, $algorithm);
        if ($key === null) {
            return RequestObjectRefusal::UnknownKey;
        }

        if (! self::verifies($object, new JWK($key->toArray()), $algorithm)) {
            return RequestObjectRefusal::BadSignature;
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

    private static function claims(string $payload): RequestObjectClaims|RequestObjectRefusal
    {
        if (self::namesAMemberTwice($payload)) {
            return RequestObjectRefusal::DuplicateMember;
        }

        try {
            /** @var mixed $claims */
            $claims = json_decode($payload, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return RequestObjectRefusal::Malformed;
        }
        if (! is_array($claims) || ($claims !== [] && array_is_list($claims))) {
            return RequestObjectRefusal::Malformed;
        }

        /** @var array<string, mixed> JSON members are named by strings, whatever PHP made of digits. */
        $named = array_combine(array_map(strval(...), array_keys($claims)), array_values($claims));

        return new RequestObjectClaims($named);
    }

    /**
     * Whether any object in `$json` names a member twice. A scan of the text, since a decoder keeps only
     * one of them: each string followed by a colon inside an object is a member name, compared decoded,
     * so `"a"` and `"a"` are the same name. Text that is not JSON is left for the decoder to refuse.
     */
    private static function namesAMemberTwice(string $json): bool
    {
        /** @var list<array<string, true>|null> $scopes An object's names so far, or null for an array. */
        $scopes = [];
        $length = strlen($json);
        for ($at = 0; $at < $length; $at++) {
            $character = $json[$at];
            if ($character === '{') {
                $scopes[] = [];
            } elseif ($character === '[') {
                $scopes[] = null;
            } elseif ($character === '}' || $character === ']') {
                array_pop($scopes);
            } elseif ($character === '"') {
                $start = $at;
                for ($at++; $at < $length && $json[$at] !== '"'; $at++) {
                    if ($json[$at] === '\\') {
                        $at++;
                    }
                }
                $next = $at + 1;
                while ($next < $length && ctype_space($json[$next])) {
                    $next++;
                }
                $top = array_key_last($scopes);
                if ($top === null || $scopes[$top] === null || ($json[$next] ?? '') !== ':') {
                    continue;
                }
                try {
                    /** @var mixed $name */
                    $name = json_decode(substr($json, $start, $at - $start + 1), flags: JSON_THROW_ON_ERROR);
                } catch (JsonException) {
                    return false;
                }
                if (! is_string($name)) {
                    return false;
                }
                if (isset($scopes[$top][$name])) {
                    return true;
                }
                $scopes[$top][$name] = true;
            }
        }

        return false;
    }
}
