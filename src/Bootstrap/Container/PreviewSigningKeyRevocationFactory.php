<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Oidc\Keys\PreviewSigningKeyRevocation;
use Clavia\Application\Port\SigningKeyStore;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

final class PreviewSigningKeyRevocationFactory
{
    public function __invoke(ContainerInterface $container): PreviewSigningKeyRevocation
    {
        /** @var SigningKeyStore $keys */
        $keys = $container->get(SigningKeyStore::class);
        /** @var AccessTokenRepository $tokens */
        $tokens = $container->get(AccessTokenRepository::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);

        return new PreviewSigningKeyRevocation($keys, $tokens, $clock);
    }
}
