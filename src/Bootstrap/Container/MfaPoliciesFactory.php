<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Management\MfaPolicies;
use Clavia\Configuration\Settings;
use Psr\Container\ContainerInterface;

final class MfaPoliciesFactory
{
    public function __invoke(ContainerInterface $container): MfaPolicies
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);

        // Enabled, and usable: the settings turn passkeys off under an issuer that is not https.
        return new MfaPolicies($settings->passkeysEnabled);
    }
}
