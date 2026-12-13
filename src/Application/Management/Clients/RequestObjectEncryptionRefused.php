<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Clients;

use DomainException;

/**
 * A content encryption declared without the key management algorithm it goes with (OpenID Connect Dynamic Client
 * Registration §2: "When request_object_encryption_enc is included, request_object_encryption_alg MUST also be
 * provided"). The Management API answers `422` at `/request_object_encryption_enc`.
 */
final class RequestObjectEncryptionRefused extends DomainException
{
    public static function encryptionWithoutAlgorithm(): self
    {
        return new self(
            'A client that declares request_object_encryption_enc declares request_object_encryption_alg too.',
        );
    }
}
