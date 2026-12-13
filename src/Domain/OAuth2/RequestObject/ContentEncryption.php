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
 * How a request object's content is encrypted (RFC 7516 §4.1.2, RFC 7518 §5.2 and §5.3;
 * docs/design/encrypted-request-objects.md §2): AES-GCM, or AES-CBC with an HMAC, each authenticating the protected
 * header with the content. The order is discovery's: the AEAD modes first.
 */
enum ContentEncryption: string
{
    case A256Gcm = 'A256GCM';
    case A128Gcm = 'A128GCM';
    case A256CbcHs512 = 'A256CBC-HS512';
    case A128CbcHs256 = 'A128CBC-HS256';
}
