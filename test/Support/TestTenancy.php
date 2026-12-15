<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support;

use Clavia\Adapter\Primary\Cli\TenantWorker;
use Clavia\Application\Tenancy\EveryTenant;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Tenancy\InstanceAddresses;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryTenantRepository;
use ClaviaTest\Support\Fake\InMemoryTenantRotation;
use Psr\Log\NullLogger;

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

    /** How a worker command reaches the tenants, over an instance holding the system tenant alone. */
    public static function worker(?Clock $clock = null): TenantWorker
    {
        return new TenantWorker(
            new EveryTenant(
                new InMemoryTenantRepository(),
                self::scope(),
                new InMemoryTenantRotation(),
                $clock ?? new FrozenClock(),
            ),
            new NullLogger(),
        );
    }
}
