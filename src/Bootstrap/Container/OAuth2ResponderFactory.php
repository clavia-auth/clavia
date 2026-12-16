<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Http\OAuth2\OAuth2Responder;
use Clavia\Adapter\Primary\Http\Shared\ErrorResponder;
use Clavia\Application\Port\Metrics;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Configuration\Settings;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Log\LoggerInterface;

final class OAuth2ResponderFactory
{
    public function __invoke(ContainerInterface $container): OAuth2Responder
    {
        /** @var ResponseFactoryInterface $responses */
        $responses = $container->get(ResponseFactoryInterface::class);
        /** @var ErrorResponder $errors */
        $errors = $container->get(ErrorResponder::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var CurrentHosts $tenant */
        $tenant = $container->get(CurrentHosts::class);

        /** @var Metrics $metrics */
        $metrics = $container->get(Metrics::class);

        /** @var LoggerInterface $logger */
        $logger = $container->get(LoggerInterface::class);

        return new OAuth2Responder($responses, $errors, $tenant, $metrics, $logger);
    }
}
