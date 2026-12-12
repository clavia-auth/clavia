<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\OAuth2\DelegatedAccess;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Psr\Container\ContainerInterface;

final class DelegatedAccessFactory
{
    public function __invoke(ContainerInterface $container): DelegatedAccess
    {
        /** @var ClientGrantRepository $grants */
        $grants = $container->get(ClientGrantRepository::class);

        return new DelegatedAccess($grants);
    }
}
