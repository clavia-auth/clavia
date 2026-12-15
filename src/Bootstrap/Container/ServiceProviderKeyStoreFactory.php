<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Secondary\Persistence\PhpDb\Database;
use Clavia\Adapter\Secondary\Saml\CustodialServiceProviderKeyStore;
use Clavia\Adapter\Secondary\Saml\Postgres\PostgresServiceProviderKeyStore;
use Clavia\Application\Port\Saml\ServiceProviderKeyStore;
use Clavia\Application\Port\SecretCipher;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Application\Tenancy\KeyCustody;
use Clavia\Configuration\Settings;
use Clavia\Domain\Shared\RandomSource;
use Psr\Container\ContainerInterface;

final class ServiceProviderKeyStoreFactory
{
    public function __invoke(ContainerInterface $container): ServiceProviderKeyStore
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var CurrentHosts $tenant */
        $tenant = $container->get(CurrentHosts::class);
        /** @var Database $database */
        $database = $container->get(Database::class);
        /** @var SecretCipher $cipher */
        $cipher = $container->get(SecretCipher::class);
        /** @var RandomSource $random */
        $random = $container->get(RandomSource::class);

        $store = new PostgresServiceProviderKeyStore($database, $cipher, $random, $tenant);
        if (! $settings->samlKeyBackend->isRemote()) {
            return $store;
        }
        /** @var KeyCustody $custody */
        $custody = $container->get(KeyCustody::class);

        // A provider keeps the system tenant's keys: this store serves every other tenant's, and refuses it.
        return new CustodialServiceProviderKeyStore($store, $custody);
    }
}
