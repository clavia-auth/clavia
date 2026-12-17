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
use Clavia\Adapter\Secondary\Signing\PerTenantEncryptionKeys;
use Clavia\Adapter\Secondary\Signing\Postgres\PostgresEncryptionKeys;
use Clavia\Adapter\Secondary\Signing\Remote\PublicKeyCache;
use Clavia\Adapter\Secondary\Signing\Remote\RemoteDecryptionKey;
use Clavia\Adapter\Secondary\Signing\Remote\RemoteEncryptionKeys;
use Clavia\Adapter\Secondary\Signing\Remote\TenantProviderKeys;
use Clavia\Application\Port\EncryptionKeys;
use Clavia\Application\Port\SecretCipher;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Bootstrap\RemoteSigningKeys;
use Clavia\Bootstrap\SigningBackend;
use Clavia\Configuration\Settings;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

/**
 * The encryption keys on the signing keys' backend: kept in PostgreSQL, or at the KMS the settings name them in
 * (`CLAVIA_ENCRYPTION_KEY_REF`), or none when a KMS deployment names none.
 */
final class EncryptionKeysFactory
{
    public function __invoke(ContainerInterface $container): EncryptionKeys
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var Database $database */
        $database = $container->get(Database::class);
        /** @var SecretCipher $cipher */
        $cipher = $container->get(SecretCipher::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        $postgres = new PostgresEncryptionKeys($database, $cipher, $clock);
        if (SigningBackend::managesItsKeys($settings)) {
            return $postgres;
        }
        /** @var TenantScope $scope */
        $scope = $container->get(TenantScope::class);

        /** @var TenantProviderKeys $provider */
        $provider = $container->get(TenantProviderKeys::class);

        // The configured provider's keys are the system tenant's; every other tenant's are those named for it there,
        // or its own rows.
        return new PerTenantEncryptionKeys($scope, self::remote($container, $settings), $postgres, $provider);
    }

    private static function remote(ContainerInterface $container, Settings $settings): EncryptionKeys
    {
        if ($settings->encryptionKeyRef === null) {
            return new NoEncryptionKeys();
        }
        $keys = new RemoteSigningKeys($container, $settings);
        $backend = $settings->signingBackend;
        /** @var PublicKeyCache $cache */
        $cache = $container->get(PublicKeyCache::class);

        return new RemoteEncryptionKeys(
            $keys->decryptionKeyFor($backend, $settings->encryptionKeyRef),
            $settings->encryptionNextKeyRef === null
                ? null
                : $keys->decryptionKeyFor($backend, $settings->encryptionNextKeyRef),
            array_map(
                static fn (string $reference): RemoteDecryptionKey => $keys->decryptionKeyFor($backend, $reference),
                $settings->encryptionRetiredKeyRefs,
            ),
            $cache,
        );
    }
}
