<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Secondary\Signing\Jose\JoseRequestObjectVerifier;
use Clavia\Application\OAuth2\RequestObject\ReadRequestObject;
use Clavia\Application\Port\ClientKeySets;
use Clavia\Configuration\Settings;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

/**
 * The request object reader on its adapter: `web-token/jwt-library` for the signature, this server's
 * issuer for the audience an object must name, and the key sets clients publish.
 */
final class ReadRequestObjectFactory
{
    public function __invoke(ContainerInterface $container): ReadRequestObject
    {
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);

        /** @var ClientKeySets $keySets */
        $keySets = $container->get(ClientKeySets::class);

        return new ReadRequestObject(new JoseRequestObjectVerifier(), $clock, $settings->issuer(), $keySets);
    }
}
