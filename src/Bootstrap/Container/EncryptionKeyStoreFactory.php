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
use Clavia\Adapter\Secondary\Signing\Postgres\PostgresEncryptionKeyStore;
use Clavia\Application\Port\EncryptionKeyStore;
use Clavia\Application\Port\SecretCipher;
use Clavia\Bootstrap\SigningBackend;
use Clavia\Configuration\Settings;
use Psr\Container\ContainerInterface;

/** The `postgres` backend's encryption keys; any other backend's are the provider's (#396), and have no store. */
final class EncryptionKeyStoreFactory
{
    public function __invoke(ContainerInterface $container): EncryptionKeyStore
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        SigningBackend::requireManagedKeys($settings);
        /** @var Database $database */
        $database = $container->get(Database::class);
        /** @var SecretCipher $cipher */
        $cipher = $container->get(SecretCipher::class);

        return new PostgresEncryptionKeyStore($database, $cipher);
    }
}
