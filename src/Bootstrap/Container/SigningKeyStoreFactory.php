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
use Clavia\Adapter\Secondary\Signing\CustodialSigningKeyStore;
use Clavia\Adapter\Secondary\Signing\Postgres\PostgresSigningKeyStore;
use Clavia\Application\Port\SecretCipher;
use Clavia\Application\Port\SigningKeyStore;
use Clavia\Application\Tenancy\KeyCustody;
use Clavia\Bootstrap\SigningBackend;
use Clavia\Configuration\Settings;
use Psr\Container\ContainerInterface;

final class SigningKeyStoreFactory
{
    public function __invoke(ContainerInterface $container): SigningKeyStore
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);

        /** @var Database $database */
        $database = $container->get(Database::class);
        /** @var SecretCipher $cipher */
        $cipher = $container->get(SecretCipher::class);
        $store = new PostgresSigningKeyStore($database, $cipher);
        if (SigningBackend::managesItsKeys($settings)) {
            return $store;
        }
        /** @var KeyCustody $custody */
        $custody = $container->get(KeyCustody::class);

        // A provider keeps the system tenant's keys: this store serves every other tenant's, and refuses it.
        return new CustodialSigningKeyStore($store, $custody);
    }
}
