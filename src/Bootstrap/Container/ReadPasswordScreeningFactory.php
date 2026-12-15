<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Management\Connections\PasswordScreening;
use Clavia\Application\Management\Connections\ReadPasswordScreening;
use Clavia\Configuration\Settings;
use Psr\Container\ContainerInterface;

/** The password screening read from the settings here, where settings are read, and handed to the use case. */
final class ReadPasswordScreeningFactory
{
    public function __invoke(ContainerInterface $container): ReadPasswordScreening
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);

        // The setting `BreachedPasswordsFactory` reads: the answer is what sign-up, a reset and the API do.
        return new ReadPasswordScreening(new PasswordScreening($settings->breachedPasswordCheck));
    }
}
