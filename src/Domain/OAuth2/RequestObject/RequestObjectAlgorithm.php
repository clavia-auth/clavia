<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\OAuth2\RequestObject;

/**
 * The algorithms a request object may be signed with (RFC 9101 §6.2; docs/design/signed-authorization-requests.md
 * §2): asymmetric only, never `none` or a MAC (RFC 8725 §3.1). What discovery will advertise
 * (`request_object_signing_alg_values_supported`) and what the verifier accepts.
 *
 * ES256 and the Edwards names meet FAPI 2.0 (Security Profile §5.4.1). No PS256: the verification
 * library implements RSA-PSS in pure PHP, at about a second of CPU per signature, and anyone can
 * send an object naming a client with an RSA key (docs/design/dpop.md §11). RS256 covers RSA keys.
 *
 * `Ed25519` is RFC 9864's fully specified name, `EdDSA` the polymorphic one it deprecates; both
 * are PureEdDSA with an `OKP` key on Ed25519, as for DPoP (docs/design/dpop.md §12).
 */
enum RequestObjectAlgorithm: string
{
    case ES256 = 'ES256';
    case Ed25519 = 'Ed25519';
    case EdDSA = 'EdDSA';
    case RS256 = 'RS256';

    /** @return list<string> */
    public static function supported(): array
    {
        return array_map(static fn (self $algorithm): string => $algorithm->value, self::cases());
    }

    /** The JWK key type a key for this algorithm has (RFC 7518 §6.1, RFC 8037 §2). */
    public function keyType(): string
    {
        return match ($this) {
            self::ES256 => 'EC',
            self::Ed25519, self::EdDSA => 'OKP',
            self::RS256 => 'RSA',
        };
    }

    /** The curve a key for this algorithm is on (`crv`), or null for an RSA key, which has none. */
    public function curve(): ?string
    {
        return match ($this) {
            self::ES256 => 'P-256',
            self::Ed25519, self::EdDSA => 'Ed25519',
            self::RS256 => null,
        };
    }
}
