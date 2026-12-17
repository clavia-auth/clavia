<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Tenancy\KeyCustody;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Bootstrap\SigningBackend;
use Clavia\Configuration\Settings;
use Clavia\Domain\Tenancy\TenantKeyReferenceRepository;
use Psr\Container\ContainerInterface;

final class KeyCustodyFactory
{
    public function __invoke(ContainerInterface $container): KeyCustody
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var TenantScope $scope */
        $scope = $container->get(TenantScope::class);

        /** @var TenantKeyReferenceRepository $references */
        $references = $container->get(TenantKeyReferenceRepository::class);

        return new KeyCustody(
            $scope,
            $references,
            ! SigningBackend::managesItsKeys($settings),
            $settings->samlKeyBackend->isRemote(),
        );
    }
}
