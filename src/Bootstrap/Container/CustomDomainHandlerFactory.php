<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Http\Management\CustomDomainHandler;
use Clavia\Adapter\Primary\Http\Management\CustomDomainView;
use Clavia\Adapter\Primary\Http\Management\ManagementResponder;
use Clavia\Application\Tenancy\CustomDomains\DeleteCustomDomain;
use Clavia\Application\Tenancy\CustomDomains\ReadCustomDomains;
use Clavia\Application\Tenancy\CustomDomains\VerifyCustomDomain;
use Psr\Container\ContainerInterface;

final class CustomDomainHandlerFactory
{
    public function __invoke(ContainerInterface $container): CustomDomainHandler
    {
        /** @var ReadCustomDomains $read */
        $read = $container->get(ReadCustomDomains::class);
        /** @var VerifyCustomDomain $verify */
        $verify = $container->get(VerifyCustomDomain::class);
        /** @var DeleteCustomDomain $delete */
        $delete = $container->get(DeleteCustomDomain::class);
        /** @var CustomDomainView $view */
        $view = $container->get(CustomDomainView::class);
        /** @var ManagementResponder $responder */
        $responder = $container->get(ManagementResponder::class);

        return new CustomDomainHandler($read, $verify, $delete, $view, $responder);
    }
}
