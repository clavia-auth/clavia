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
use Clavia\Adapter\Secondary\Signing\NoEncryptionKeys;
use Clavia\Adapter\Secondary\Signing\Postgres\PostgresEncryptionKeys;
use Clavia\Application\Port\EncryptionKeys;
use Clavia\Application\Port\SecretCipher;
use Clavia\Bootstrap\SigningBackend;
use Clavia\Configuration\Settings;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

/** The encryption keys on the signing keys' backend: kept in PostgreSQL, or none yet with a KMS (#396). */
final class EncryptionKeysFactory
{
    public function __invoke(ContainerInterface $container): EncryptionKeys
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        if (! SigningBackend::managesItsKeys($settings)) {
            return new NoEncryptionKeys();
        }
        /** @var Database $database */
        $database = $container->get(Database::class);
        /** @var SecretCipher $cipher */
        $cipher = $container->get(SecretCipher::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);

        return new PostgresEncryptionKeys($database, $cipher, $clock);
    }
}
