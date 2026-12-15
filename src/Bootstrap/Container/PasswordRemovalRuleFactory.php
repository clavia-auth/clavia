<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Authentication\Account\PasswordRemovalRule;
use Clavia\Application\Authentication\Account\WaysIn;
use Clavia\Configuration\Settings;
use Clavia\Domain\Authentication\Mfa\MfaFactorRepository;
use Clavia\Domain\Authentication\Passkey\PasskeyRepository;
use Clavia\Domain\Connection\ConnectionRepository;
use Psr\Container\ContainerInterface;

final class PasswordRemovalRuleFactory
{
    public function __invoke(ContainerInterface $container): PasswordRemovalRule
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var PasskeyRepository|null $passkeys */
        $passkeys = $settings->passkeysEnabled ? $container->get(PasskeyRepository::class) : null;
        /** @var MfaFactorRepository $factors */
        $factors = $container->get(MfaFactorRepository::class);
        /** @var ConnectionRepository $connections */
        $connections = $container->get(ConnectionRepository::class);

        /** @var WaysIn $waysIn */
        $waysIn = $container->get(WaysIn::class);

        return new PasswordRemovalRule($passkeys, $factors, $connections, $settings->passkeySatisfiesMfa, $waysIn);
    }
}
