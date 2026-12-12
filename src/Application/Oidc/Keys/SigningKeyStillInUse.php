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
use RuntimeException;

/**
 * The key named is the active or the next key: revoking it alone would leave nothing to sign with, or a key
 * the same compromise exposed. Rotate and revoke replaces both.
 */
final class SigningKeyStillInUse extends RuntimeException
{
    public static function for(SigningKey $key): self
    {
        return new self(sprintf(
            'Signing key %s is the %s key. Rotate and revoke instead (`clavia keys:rotate --revoke`): a fresh key '
            . 'takes over, and the active and next keys are revoked.',
            $key->kid(),
            $key->status()->value,
        ));
    }
}
