<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Client;

/**
 * Why a client assertion (`private_key_jwt`, RFC 7523 §3) does not authenticate its client: for the log alone.
 * The client is answered one `invalid_client` whatever it is (docs/design/multi-tenancy-organisations.md §5.6).
 */
enum ClientAssertionRefusal: string
{
    /** Not one compact JWS with one signature and a JSON object for payload; or a `crit` header. */
    case Malformed = 'malformed';
    /** A `typ` that is not `client-authentication+jwt`: another kind of JWT. */
    case Type = 'type';
    /** An `alg` the client's keys do not sign with, or none this server verifies. */
    case Algorithm = 'algorithm';
    /** No key of the client's for that `kid` and algorithm. */
    case UnknownKey = 'unknown_key';
    /** The client publishes its keys at a URL that cannot be read. */
    case KeysUnavailable = 'keys_unavailable';
    case BadSignature = 'bad_signature';
    /** A member named twice in the payload, which two readers could read two ways. */
    case DuplicateMember = 'duplicate_member';
    /**
     * An authorization request's parameters in the payload: a request object (RFC 9101), signed with the same key
     * and possibly seen in a browser, presented as an assertion. A request object always carries `client_id`, an
     * assertion never, so neither kind passes for the other.
     */
    case AnotherKind = 'another_kind';
    /** `iss` and `sub` are not both the client's id. */
    case Subject = 'subject';
    /** `aud` is not one string naming this server: its issuer, or the URL of the endpoint it was sent to. */
    case Audience = 'audience';
    case Expired = 'expired';
    /** `exp` further than the longest lifetime allowed, from `iat` or from now. */
    case Lifetime = 'lifetime';
    /** `iat` or `nbf` ahead of this server's clock. */
    case NotYetValid = 'not_yet_valid';
    /** No `jti`, or one that is not a short string. */
    case Jti = 'jti';
    /** The `jti` was already spent by this client. */
    case Replayed = 'replayed';
}
