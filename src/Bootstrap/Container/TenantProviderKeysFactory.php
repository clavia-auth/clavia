<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Secondary\Saml\Remote\CertificateCache;
use Clavia\Adapter\Secondary\Signing\Remote\PublicKeyCache;
use Clavia\Adapter\Secondary\Signing\Remote\TenantProviderKeys;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Bootstrap\ProviderKeyFactory;
use Clavia\Bootstrap\RemoteSigningKeys;
use Clavia\Bootstrap\SigningBackend;
use Clavia\Configuration\Settings;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\RandomSource;
use Clavia\Domain\Tenancy\TenantKeyReferenceRepository;
use Psr\Container\ContainerInterface;

/**
 * The keys tenants keep at the instance's providers, built with the providers the settings name: none for a backend
 * that is `postgres`, where no tenant's keys can be anywhere else.
 */
final class TenantProviderKeysFactory
{
    public function __invoke(ContainerInterface $container): TenantProviderKeys
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        $keys = new RemoteSigningKeys($container, $settings);
        /** @var TenantScope $scope */
        $scope = $container->get(TenantScope::class);
        /** @var TenantKeyReferenceRepository $references */
        $references = $container->get(TenantKeyReferenceRepository::class);
        /** @var SigningAlgorithm $algorithm */
        $algorithm = $container->get(SigningAlgorithm::class);
        /** @var PublicKeyCache $publicKeys */
        $publicKeys = $container->get(PublicKeyCache::class);
        /** @var CertificateCache $certificates */
        $certificates = $container->get(CertificateCache::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var RandomSource $random */
        $random = $container->get(RandomSource::class);
        /** @var CurrentHosts $hosts */
        $hosts = $container->get(CurrentHosts::class);

        return new TenantProviderKeys(
            $scope,
            $references,
            SigningBackend::managesItsKeys($settings) ? null : new ProviderKeyFactory($keys, $settings->signingBackend),
            $settings->samlKeyBackend->isRemote()
                ? new ProviderKeyFactory($keys, $settings->samlKeyBackend->value)
                : null,
            $algorithm,
            $publicKeys,
            $certificates,
            $clock,
            $random,
            $hosts,
        );
    }
}
