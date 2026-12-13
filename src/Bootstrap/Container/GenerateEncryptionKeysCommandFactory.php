<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Cli\GenerateEncryptionKeysCommand;
use Clavia\Application\Oidc\Keys\GenerateEncryptionKeys;
use Clavia\Application\Oidc\Keys\PrepareNextEncryptionKey;
use Psr\Container\ContainerInterface;

final class GenerateEncryptionKeysCommandFactory
{
    public function __invoke(ContainerInterface $container): GenerateEncryptionKeysCommand
    {
        /** @var GenerateEncryptionKeys $generate */
        $generate = $container->get(GenerateEncryptionKeys::class);
        /** @var PrepareNextEncryptionKey $prepare */
        $prepare = $container->get(PrepareNextEncryptionKey::class);

        return new GenerateEncryptionKeysCommand($generate, $prepare);
    }
}
