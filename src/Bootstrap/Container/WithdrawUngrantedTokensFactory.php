<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Management\ResourceServers\WithdrawUngrantedTokens;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

final class WithdrawUngrantedTokensFactory
{
    public function __invoke(ContainerInterface $container): WithdrawUngrantedTokens
    {
        /** @var ClientGrantRepository $grants */
        $grants = $container->get(ClientGrantRepository::class);
        /** @var AccessTokenRepository $tokens */
        $tokens = $container->get(AccessTokenRepository::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);

        return new WithdrawUngrantedTokens($grants, $tokens, $clock);
    }
}
