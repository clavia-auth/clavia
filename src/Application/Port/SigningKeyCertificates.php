<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

use Clavia\Domain\Oidc\PublicJwk;
use Clavia\Domain\Oidc\SigningKeyCertificate;

/**
 * The self-signed certificate of each token signing key, for every backend.
 *
 * A certificate needs a signature from its own key, and only the active and the next key can give one
 * ({@see TokenSigner::signCertificate()}): so a key's certificate is built the first time it is asked
 * for while the key is next or active, through the signer, and kept. It never changes afterwards,
 * whatever the key becomes: a relying party that pinned it keeps finding the same bytes.
 */
interface SigningKeyCertificates
{
    /**
     * The key's certificate: the one kept, or, for the active or the next key, one built and kept now.
     *
     * @return SigningKeyCertificate|null Null when the key has none and cannot get one now: a key
     *                                    retired before it was ever asked for, or a signer that refused
     *                                    (the provider unreachable, a rotation in the meantime), in which
     *                                    case the next call tries again.
     */
    public function of(PublicJwk $key): ?SigningKeyCertificate;
}
