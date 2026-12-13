<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Oidc\Keys\RotateEncryptionKey;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\EncryptionKeyStore;
use Clavia\Application\Port\TransactionManager;
use Clavia\Configuration\Settings;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

final class RotateEncryptionKeyFactory
{
    public function __invoke(ContainerInterface $container): RotateEncryptionKey
    {
        /** @var EncryptionKeyStore $keys */
        $keys = $container->get(EncryptionKeyStore::class);
        /** @var TransactionManager $transactions */
        $transactions = $container->get(TransactionManager::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        $grace = $settings->encryptionKeyGraceDays * 86_400;
        assert($grace > 0);
        /** @var DomainEvents $events */
        $events = $container->get(DomainEvents::class);

        return new RotateEncryptionKey($keys, $transactions, $clock, $grace, $events);
    }
}
