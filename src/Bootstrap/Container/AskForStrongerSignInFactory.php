<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Authentication\Mfa\AskForStrongerSignIn;
use Clavia\Application\Authentication\Mfa\BeginEnrolmentOnTheWay;
use Clavia\Application\Authentication\Mfa\BeginStepUp;
use Psr\Container\ContainerInterface;

final class AskForStrongerSignInFactory
{
    public function __invoke(ContainerInterface $container): AskForStrongerSignIn
    {
        /** @var BeginStepUp $beginStepUp */
        $beginStepUp = $container->get(BeginStepUp::class);
        /** @var BeginEnrolmentOnTheWay $beginEnrolment */
        $beginEnrolment = $container->get(BeginEnrolmentOnTheWay::class);

        return new AskForStrongerSignIn($beginStepUp, $beginEnrolment);
    }
}
