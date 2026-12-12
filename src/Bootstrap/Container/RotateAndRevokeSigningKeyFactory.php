<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Oidc\Keys\RotateAndRevokeSigningKey;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\SigningKeyCertificates;
use Clavia\Application\Port\SigningKeyStore;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

final class RotateAndRevokeSigningKeyFactory
{
    public function __invoke(ContainerInterface $container): RotateAndRevokeSigningKey
    {
        /** @var SigningKeyStore $keys */
        $keys = $container->get(SigningKeyStore::class);
        /** @var AccessTokenRepository $tokens */
        $tokens = $container->get(AccessTokenRepository::class);
        /** @var TransactionManager $transactions */
        $transactions = $container->get(TransactionManager::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var SigningAlgorithm $algorithm */
        $algorithm = $container->get(SigningAlgorithm::class);
        /** @var DomainEvents $events */
        $events = $container->get(DomainEvents::class);
        /** @var SigningKeyCertificates $certificates */
        $certificates = $container->get(SigningKeyCertificates::class);

        return new RotateAndRevokeSigningKey($keys, $tokens, $transactions, $clock, $algorithm, $events, $certificates);
    }
}
