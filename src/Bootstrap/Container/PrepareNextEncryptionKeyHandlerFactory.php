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
use Clavia\Application\Tenancy\KeyCustody;
use Psr\Container\ContainerInterface;

final class PrepareNextEncryptionKeyHandlerFactory
{
    public function __invoke(ContainerInterface $container): PrepareNextEncryptionKeyHandler
    {
        /** @var PrepareNextEncryptionKey $prepare */
        $prepare = $container->get(PrepareNextEncryptionKey::class);
        /** @var KeyCustody $custody */
        $custody = $container->get(KeyCustody::class);
        /** @var ManagementResponder $responder */
        $responder = $container->get(ManagementResponder::class);

        return new PrepareNextEncryptionKeyHandler($prepare, $custody, $responder);
    }
}
