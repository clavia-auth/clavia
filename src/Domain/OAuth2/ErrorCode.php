<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\OAuth2;

/**
 * The registered OAuth 2.0 error codes this server answers with
 * (RFC 6749 §4.1.2.1 for the authorization endpoint, §5.2 for the token endpoint), and
 * those OpenID Connect adds to the authorization endpoint's.
 */
enum ErrorCode: string
{
    /** A required parameter is missing, repeated, or malformed. */
    case InvalidRequest = 'invalid_request';

    /** Client authentication failed, or the client is unknown. */
    case InvalidClient = 'invalid_client';

    /** The code (or other grant) is invalid, expired, revoked, spent, or was issued to someone else. */
    case InvalidGrant = 'invalid_grant';

    /** The client is not registered for what it asked. */
    case UnauthorizedClient = 'unauthorized_client';

    /** The token endpoint does not offer this `grant_type`. */
    case UnsupportedGrantType = 'unsupported_grant_type';

    /** The authorization endpoint does not offer this `response_type`. */
    case UnsupportedResponseType = 'unsupported_response_type';

    /** The requested scope is unknown, malformed, or more than may be granted. */
    case InvalidScope = 'invalid_scope';

    /**
     * The `audience` names no API this server issues tokens for. RFC 8707 §2 registers
     * the code for exactly this condition; this server spells the parameter `audience`,
     * as the hosted providers do, rather than RFC 8707's multi-valued `resource`.
     */
    case InvalidTarget = 'invalid_target';

    /**
     * The API exists, but this client may not have a token for it. Registered for the
     * authorization endpoint (RFC 6749 §4.1.2.1) and used at the token endpoint the way
     * Auth0 uses it: a different fix from an unknown API, and from a scope too wide.
     */
    case AccessDenied = 'access_denied';

    /**
     * `prompt=none`, and nobody is signed in: the person would have had to be shown the
     * login page (OpenID Connect Core §3.1.2.6).
     */
    case LoginRequired = 'login_required';

    /**
     * `prompt=none`, and the person would have had to be asked for consent (OpenID
     * Connect Core §3.1.2.6).
     */
    case ConsentRequired = 'consent_required';

    /** RFC 8628 §3.5: the person has not decided yet; the device polls again. */
    case AuthorizationPending = 'authorization_pending';

    /** RFC 8628 §3.5: polled too often; the interval grows by five seconds. */
    case SlowDown = 'slow_down';

    /** RFC 8628 §3.5: the device code ran out; the device starts again. */
    case ExpiredToken = 'expired_token';

    /** RFC 7009 §2.2.1: a `token_type_hint` naming a kind of token the server does not keep. */
    case UnsupportedTokenType = 'unsupported_token_type';

    /** OpenID Connect Core §6.1: a request object passed by value, where this server does not take one. */
    case RequestNotSupported = 'request_not_supported';

    /** RFC 9101 §7: the request object is not valid (signature, key, claims, lifetime). */
    case InvalidRequestObject = 'invalid_request_object';

    /** OpenID Connect Core §6.2: a request object passed by reference, which this server does not take. */
    case RequestUriNotSupported = 'request_uri_not_supported';

    /**
     * RFC 6749 §4.1.2.1: the server cannot handle the request for now. Registered for the
     * authorization endpoint; also the body of the token endpoint's `429`, which RFC 6749
     * gives no code of its own.
     */
    case TemporarilyUnavailable = 'temporarily_unavailable';

    /**
     * `prompt=none`, and the person is signed in but would have to do more — here, give
     * another factor (OpenID Connect Core §3.1.2.6).
     */
    case InteractionRequired = 'interaction_required';

    /**
     * The person cannot be authenticated to any level the request accepts (OpenID Connect
     * Core Error Code `unmet_authentication_requirements` 1.0).
     */
    case UnmetAuthenticationRequirements = 'unmet_authentication_requirements';

    /** RFC 9449 §5: the DPoP proof is missing where required, malformed, or not for this request. */
    case InvalidDpopProof = 'invalid_dpop_proof';

    /** RFC 9449 §8: the proof must carry the nonce this server provides in `DPoP-Nonce`. */
    case UseDpopNonce = 'use_dpop_nonce';
}
