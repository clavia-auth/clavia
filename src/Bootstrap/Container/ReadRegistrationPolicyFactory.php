<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Management\ClientRegistration\ReadRegistrationPolicy;
use Clavia\Application\Management\ClientRegistration\RegistrationMode;
use Clavia\Application\Management\ClientRegistration\RegistrationPolicy;
use Clavia\Configuration\Settings;
use Psr\Container\ContainerInterface;

/** The registration policy read from the settings here, where settings are read, and handed to the use case. */
final class ReadRegistrationPolicyFactory
{
    public function __invoke(ContainerInterface $container): ReadRegistrationPolicy
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        // The lifetimes `clients:purge-unused` deletes by: the same settings, so the answer is what the purge does.
        $unused = $settings->clientRegistrationUnusedLifetime;
        $openUnused = $settings->clientRegistrationOpenUnusedLifetime;
        $openIdle = $settings->clientRegistrationOpenIdleLifetime;
        assert($unused > 0 && $openUnused > 0 && $openIdle > 0);

        return new ReadRegistrationPolicy(new RegistrationPolicy(
            RegistrationMode::from($settings->clientRegistration->value),
            $unused,
            $openUnused,
            $openIdle,
        ));
    }
}
