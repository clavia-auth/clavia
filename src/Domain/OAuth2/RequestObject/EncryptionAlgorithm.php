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
 * How a client encrypts a request object's content key to this server (RFC 9101 §6.1, RFC 7516 §4.1.1;
 * docs/design/encrypted-request-objects.md §2): RSAES-OAEP with SHA-256 and MGF1-SHA-256 (RFC 7518 §4.3), to an
 * encryption key the JWKS publishes. Never `RSA1_5`, whose padding oracle RFC 8725 §3.2 warns about, never `dir` or a
 * shared key: this server holds no secret a client shares.
 */
enum EncryptionAlgorithm: string
{
    case RsaOaep256 = 'RSA-OAEP-256';
}
