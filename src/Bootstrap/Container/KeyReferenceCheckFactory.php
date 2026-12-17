<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Secondary\Signing\Remote\ProviderKeyReferenceCheck;
use Clavia\Adapter\Secondary\Signing\Remote\TenantProviderKeys;
use Clavia\Domain\Shared\RandomSource;
use Psr\Container\ContainerInterface;

final class KeyReferenceCheckFactory
{
    public function __invoke(ContainerInterface $container): ProviderKeyReferenceCheck
    {
        /** @var TenantProviderKeys $keys */
        $keys = $container->get(TenantProviderKeys::class);
        /** @var RandomSource $random */
        $random = $container->get(RandomSource::class);

        return new ProviderKeyReferenceCheck($keys, $random);
    }
}
