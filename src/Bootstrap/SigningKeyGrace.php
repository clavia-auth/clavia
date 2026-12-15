<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap;

use Clavia\Application\Oidc\Keys\RotateSigningKey;
use Clavia\Configuration\Settings;

/**
 * How long a retired signing key stays published, from this deployment's settings: the one place it is worked out,
 * for the rotation that retires a key and for the list that says when the active key would leave the JWKS.
 */
final class SigningKeyGrace
{
    private function __construct()
    {
    }

    /**
     * {@see RotateSigningKey::grace()} over the longest lifetime of anything the server signs: ID tokens and access
     * tokens alike, so the grace cannot fall short whichever format an API chose.
     *
     * @return positive-int Seconds.
     */
    public static function seconds(Settings $settings): int
    {
        $longest = max($settings->idTokenLifetime, $settings->accessTokenLifetime);
        assert($longest > 0);

        return RotateSigningKey::grace($longest);
    }
}
