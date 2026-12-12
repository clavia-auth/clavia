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
use Clavia\Adapter\Primary\Http\Management\RevokeSigningKeyHandler;
use Clavia\Application\Oidc\Keys\RevokeSigningKey;
use Clavia\Bootstrap\SigningBackend;
use Clavia\Configuration\Settings;
use Psr\Container\ContainerInterface;

/** The use case only for the `postgres` backend, as {@see SigningKeysHandlerFactory} builds its own. */
final class RevokeSigningKeyHandlerFactory
{
    public function __invoke(ContainerInterface $container): RevokeSigningKeyHandler
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var RevokeSigningKey|null $revoke */
        $revoke = SigningBackend::managesItsKeys($settings) ? $container->get(RevokeSigningKey::class) : null;
        /** @var ManagementResponder $responder */
        $responder = $container->get(ManagementResponder::class);

        return new RevokeSigningKeyHandler($revoke, $responder);
    }
}
