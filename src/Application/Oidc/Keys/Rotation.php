<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Oidc\Keys;

use Clavia\Domain\Oidc\SigningKey;
use Clavia\Domain\Oidc\SigningKeyCertificate;

/**
 * The outcome of a key rotation.
 */
final readonly class Rotation
{
    /**
     * @param SigningKey                 $active             The key that signs from now on: the next key promoted,
     *                                                       or a fresh one when there was none.
     * @param SigningKey|null            $retired            The key it replaced, still published for the grace
     *                                                       period; null when there was no active key to replace.
     * @param SigningKey                 $next               The new next key, published from now on.
     * @param SigningKeyCertificate|null $activeCertificate  The new active key's; null only if the signer refused.
     * @param SigningKeyCertificate|null $retiredCertificate The replaced key's, if it was ever given one.
     * @param SigningKeyCertificate|null $nextCertificate    The new next key's; null only if the signer refused.
     * @param list<SigningKey>           $revoked            Within *rotate and revoke*, the keys it revoked: the
     *                                                       active key, and the next key if there was one. Empty
     *                                                       otherwise; `$retired` is null then.
     */
    public function __construct(
        public SigningKey $active,
        public ?SigningKey $retired,
        public SigningKey $next,
        public ?SigningKeyCertificate $activeCertificate = null,
        public ?SigningKeyCertificate $retiredCertificate = null,
        public ?SigningKeyCertificate $nextCertificate = null,
        public array $revoked = [],
    ) {
    }
}
