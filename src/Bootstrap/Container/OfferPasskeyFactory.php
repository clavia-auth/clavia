<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Authentication\Passkey\OfferPasskey;
use Clavia\Application\Authentication\Passkey\RecentSignIn;
use Clavia\Application\Port\AttemptCounter;
use Clavia\Application\Port\LoginStateStore;
use Clavia\Configuration\Settings;
use Clavia\Domain\Authentication\Passkey\PasskeyRepository;
use Clavia\Domain\Connection\ConnectionRepository;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Shared\SecretGenerator;
use Psr\Container\ContainerInterface;

final class OfferPasskeyFactory
{
    public function __invoke(ContainerInterface $container): OfferPasskey
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var UserRepository $users */
        $users = $container->get(UserRepository::class);
        /** @var ConnectionRepository $connections */
        $connections = $container->get(ConnectionRepository::class);
        /** @var PasskeyRepository|null $passkeys */
        $passkeys = $settings->passkeysEnabled ? $container->get(PasskeyRepository::class) : null;
        /** @var RecentSignIn $recentSignIn */
        $recentSignIn = $container->get(RecentSignIn::class);
        /** @var AttemptCounter $offers */
        $offers = $container->get(AttemptCounter::class);
        /** @var LoginStateStore $loginStates */
        $loginStates = $container->get(LoginStateStore::class);
        /** @var SecretGenerator $secrets */
        $secrets = $container->get(SecretGenerator::class);
        $interval = $settings->passkeyOfferIntervalDays;
        assert($interval > 0);

        return new OfferPasskey(
            $users,
            $connections,
            $passkeys,
            $recentSignIn,
            $offers,
            $loginStates,
            $secrets,
            $interval,
        );
    }
}
