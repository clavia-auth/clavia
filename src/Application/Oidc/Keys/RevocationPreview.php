<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Oidc\Keys;

use Clavia\Domain\OAuth2\SignedAccessTokens;
use Clavia\Domain\Oidc\SigningKey;
use DateTimeImmutable;

/**
 * What revoking a signing key now would revoke, revoking nothing: {@see PreviewSigningKeyRevocation}.
 */
final readonly class RevocationPreview
{
    /**
     * @param DateTimeImmutable|null $signedFrom  When the key started signing: the window older tokens are estimated
     *                                            by. Null for a key that never signed.
     * @param DateTimeImmutable|null $signedUntil When it stopped, or now while it signs.
     * @param SignedAccessTokens     $tokens      The live access tokens the revocation would revoke.
     */
    public function __construct(
        public SigningKey $key,
        public ?DateTimeImmutable $signedFrom,
        public ?DateTimeImmutable $signedUntil,
        public SignedAccessTokens $tokens,
    ) {
    }
}
