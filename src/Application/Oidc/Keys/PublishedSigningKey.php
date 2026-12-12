<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Oidc\Keys;

use Clavia\Domain\Oidc\PublicJwk;
use Clavia\Domain\Oidc\SigningKeyCertificate;

/**
 * A key of the JWKS: its public half, and its certificate (`x5c`, RFC 7517 §4.7) where it has one.
 */
final readonly class PublishedSigningKey
{
    /**
     * @param SigningKeyCertificate|null $certificate Null for a key retired before it was given one, or while
     *                                                the signer cannot sign one.
     */
    public function __construct(
        public PublicJwk $jwk,
        public ?SigningKeyCertificate $certificate,
    ) {
    }
}
