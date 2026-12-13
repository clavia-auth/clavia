<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Http\Management\ManagementResponder;
use Clavia\Adapter\Primary\Http\Management\PrepareNextEncryptionKeyHandler;
use Clavia\Application\Oidc\Keys\PrepareNextEncryptionKey;
use Clavia\Bootstrap\SigningBackend;
use Clavia\Configuration\Settings;
use Psr\Container\ContainerInterface;

final class PrepareNextEncryptionKeyHandlerFactory
{
    public function __invoke(ContainerInterface $container): PrepareNextEncryptionKeyHandler
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var PrepareNextEncryptionKey|null $prepare */
        $prepare = SigningBackend::managesItsKeys($settings) ? $container->get(PrepareNextEncryptionKey::class) : null;
        /** @var ManagementResponder $responder */
        $responder = $container->get(ManagementResponder::class);

        return new PrepareNextEncryptionKeyHandler($prepare, $responder);
    }
}
