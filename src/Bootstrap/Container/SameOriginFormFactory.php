<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Http\Auth\SameOriginForm;
use Clavia\Adapter\Primary\Http\Shared\ErrorResponder;
use Clavia\Application\Tenancy\CurrentHosts;
use Psr\Container\ContainerInterface;

final class SameOriginFormFactory
{
    public function __invoke(ContainerInterface $container): SameOriginForm
    {
        /** @var CurrentHosts $tenant */
        $tenant = $container->get(CurrentHosts::class);
        /** @var ErrorResponder $errors */
        $errors = $container->get(ErrorResponder::class);

        return new SameOriginForm($tenant, $errors);
    }
}
