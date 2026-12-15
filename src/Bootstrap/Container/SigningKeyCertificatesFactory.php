<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Secondary\Signing\X509\SelfSignedSigningKeyCertificates;
use Clavia\Adapter\Secondary\Signing\X509\SigningKeyCertificateStore;
use Clavia\Application\Port\SigningKeyCertificates;
use Clavia\Application\Port\TokenSigner;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Configuration\Settings;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\RandomSource;
use Psr\Container\ContainerInterface;
use Psr\Log\LoggerInterface;

/**
 * The token signing keys' certificates, for whichever backend signs: built through the signer, named
 * by the issuer's host. Building it calls no provider: the first certificate asked for does.
 */
final class SigningKeyCertificatesFactory
{
    public function __invoke(ContainerInterface $container): SigningKeyCertificates
    {
        /** @var TokenSigner $signer */
        $signer = $container->get(TokenSigner::class);
        /** @var SigningKeyCertificateStore $store */
        $store = $container->get(SigningKeyCertificateStore::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var RandomSource $random */
        $random = $container->get(RandomSource::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var CurrentHosts $tenant */
        $tenant = $container->get(CurrentHosts::class);
        /** @var LoggerInterface $logger */
        $logger = $container->get(LoggerInterface::class);

        return new SelfSignedSigningKeyCertificates(
            $signer,
            $store,
            $clock,
            $random,
            $tenant,
            $logger,
        );
    }
}
