<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support;

use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Tenancy\InstanceAddresses;

/**
 * The instance the unit tests live in: the test environment's root domain, its system tenant
 * served where the settings put it.
 */
final class TestTenancy
{
    private function __construct()
    {
    }

    public static function instance(): InstanceAddresses
    {
        return InstanceAddresses::of(
            TestEnvironment::ROOT_DOMAIN,
            'https://auth.' . TestEnvironment::ROOT_DOMAIN,
            'auth.' . TestEnvironment::ROOT_DOMAIN,
            null,
        );
    }

    public static function scope(): TenantScope
    {
        return new TenantScope(self::instance());
    }
}
