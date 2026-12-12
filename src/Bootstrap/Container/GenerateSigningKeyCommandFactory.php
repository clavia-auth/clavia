<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Cli\GenerateSigningKeyCommand;
use Clavia\Application\Oidc\Keys\GenerateSigningKey;
use Clavia\Application\Oidc\Keys\PrepareNextSigningKey;
use Psr\Container\ContainerInterface;

final class GenerateSigningKeyCommandFactory
{
    public function __invoke(ContainerInterface $container): GenerateSigningKeyCommand
    {
        /** @var GenerateSigningKey $useCase */
        $useCase = $container->get(GenerateSigningKey::class);

        /** @var PrepareNextSigningKey $prepare */
        $prepare = $container->get(PrepareNextSigningKey::class);

        return new GenerateSigningKeyCommand($useCase, $prepare);
    }
}
