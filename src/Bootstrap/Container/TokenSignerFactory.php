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
use Clavia\Adapter\Secondary\Signing\PerTenantTokenSigner;
use Clavia\Adapter\Secondary\Signing\Postgres\PostgresTokenSigner;
use Clavia\Adapter\Secondary\Signing\Remote\PublicKeyCache;
use Clavia\Adapter\Secondary\Signing\Remote\RemoteTokenSigner;
use Clavia\Adapter\Secondary\Signing\Remote\TenantProviderKeys;
use Clavia\Application\Port\SecretCipher;
use Clavia\Application\Port\TokenSigner;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Bootstrap\RemoteSigningKeys;
use Clavia\Bootstrap\SigningBackend;
use Clavia\Configuration\Settings;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

/**
 * The configured signing backend: `postgres`, or the remote key `CLAVIA_SIGNING_KEY_REF`
 * names with the next key (`CLAVIA_SIGNING_NEXT_KEY_REF`) and the retired keys still
 * published beside it.
 */
final class TokenSignerFactory
{
    public function __invoke(ContainerInterface $container): TokenSigner
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);

        /** @var Database $database */
        $database = $container->get(Database::class);
        /** @var SecretCipher $cipher */
        $cipher = $container->get(SecretCipher::class);
        $postgres = new PostgresTokenSigner($database, $cipher, $clock);
        if (SigningBackend::managesItsKeys($settings)) {
            return $postgres;
        }

        // Settings refuse a remote backend without a key reference.
        assert($settings->signingKeyRef !== null);
        $keys = new RemoteSigningKeys($container, $settings);
        /** @var SigningAlgorithm $algorithm */
        $algorithm = $container->get(SigningAlgorithm::class);
        /** @var PublicKeyCache $cache */
        $cache = $container->get(PublicKeyCache::class);

        /** @var TenantScope $scope */
        $scope = $container->get(TenantScope::class);

        /** @var TenantProviderKeys $provider */
        $provider = $container->get(TenantProviderKeys::class);

        // The configured provider signs for the system tenant; every other tenant with the keys named for it there, or
        // with its own rows.
        return new PerTenantTokenSigner($scope, new RemoteTokenSigner(
            $keys->key($settings->signingKeyRef),
            array_map($keys->key(...), $settings->signingRetiredKeyRefs),
            $algorithm,
            $cache,
            $settings->signingNextKeyRef === null ? null : $keys->key($settings->signingNextKeyRef),
        ), $postgres, $provider);
    }
}
