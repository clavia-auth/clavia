<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Http\Oidc\JwksHandler;
use Clavia\Application\Oidc\Keys\PublishEncryptionKeys;
use Clavia\Application\Oidc\Keys\PublishSigningKeys;
use Psr\Container\ContainerInterface;
use Psr\Log\LoggerInterface;

final class JwksHandlerFactory
{
    public function __invoke(ContainerInterface $container): JwksHandler
    {
        /** @var PublishSigningKeys $publish */
        $publish = $container->get(PublishSigningKeys::class);

        /** @var PublishEncryptionKeys $encryption */
        $encryption = $container->get(PublishEncryptionKeys::class);

        /** @var LoggerInterface $logger */
        $logger = $container->get(LoggerInterface::class);

        return new JwksHandler($publish, $encryption, $logger);
    }
}
