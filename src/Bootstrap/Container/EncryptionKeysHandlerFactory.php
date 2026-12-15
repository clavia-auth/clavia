<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Http\Management\EncryptionKeysHandler;
use Clavia\Adapter\Primary\Http\Management\ManagementResponder;
use Clavia\Application\Oidc\Keys\ListEncryptionKeys;
use Clavia\Application\Oidc\Keys\RotateEncryptionKey;
use Clavia\Application\Tenancy\KeyCustody;
use Psr\Container\ContainerInterface;

/** The use cases only for the `postgres` backend, as {@see SigningKeysHandlerFactory} builds its own. */
final class EncryptionKeysHandlerFactory
{
    public function __invoke(ContainerInterface $container): EncryptionKeysHandler
    {
        /** @var ListEncryptionKeys $list */
        $list = $container->get(ListEncryptionKeys::class);
        /** @var RotateEncryptionKey $rotate */
        $rotate = $container->get(RotateEncryptionKey::class);
        /** @var KeyCustody $custody */
        $custody = $container->get(KeyCustody::class);
        /** @var ManagementResponder $responder */
        $responder = $container->get(ManagementResponder::class);

        return new EncryptionKeysHandler($list, $rotate, $custody, $responder);
    }
}
