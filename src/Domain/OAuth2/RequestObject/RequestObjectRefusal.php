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
 * Why a request object was refused (docs/design/signed-authorization-requests.md §4). For the log
 * only: the client is told `invalid_request_object` and one description, whatever the reason, so a
 * forger learns nothing about which check failed.
 */
enum RequestObjectRefusal: string
{
    /** Not a compact JWS, more than one signature, an unknown critical header, a payload that is no JSON object. */
    case Malformed = 'malformed';
    /**
     * A JWE (RFC 9101 §6.1) that does not decrypt: an algorithm or a content encryption not accepted, a `kid` of no
     * encryption key this server holds (or one past its grace), a `zip`, a content key or a tag that does not hold.
     * One reason for all of them, as the client is told one answer.
     */
    case Decryption = 'decryption';
    /** A JWE that decrypts to anything but a signed object: encryption never stands in for a signature. */
    case Unsigned = 'unsigned';
    /** A JWE from an address past the sign-in throttle: not decrypted at all. */
    case Throttled = 'throttled';
    /** The client registered no keys, or none the `kid` and the algorithm pick. */
    case UnknownKey = 'unknown_key';
    /** The client's `jwks_uri` could not be read, and no set read before is at hand. */
    case KeysUnavailable = 'keys_unavailable';
    case BadSignature = 'bad_signature';
    /** `none`, a MAC, PS256, or another algorithm than the client pinned. */
    case Algorithm = 'algorithm';
    /** A `typ` other than `oauth-authz-req+jwt` (RFC 9101 §10.8). */
    case Type = 'type';
    /** A member named twice in the payload (RFC 7519 §4). */
    case DuplicateMember = 'duplicate_member';
    case Issuer = 'issuer';
    case Audience = 'audience';
    case ClientId = 'client_id';
    /** `nbf` or `exp` missing, expired, not yet valid, or further apart than an hour. */
    case Lifetime = 'lifetime';
    /** A `request` or `request_uri` inside the object (RFC 9101 §4). */
    case NestedRequest = 'nested_request';
    /** A parameter that is not a string (`max_age` may be an integer). */
    case Parameter = 'parameter';
}
