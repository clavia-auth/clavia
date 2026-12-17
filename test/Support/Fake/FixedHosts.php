<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\Tenancy\CustomDomainName;
use Clavia\Domain\Tenancy\InstanceAddresses;
use Clavia\Domain\Tenancy\TenantHosts;
use Clavia\Domain\Tenancy\TenantIdentity;
use ClaviaTest\Support\TestTenancy;

/**
 * The addresses of one tenant, whatever the scope: for a use case or an adapter tested on its own,
 * outside the scope the edge would have entered.
 */
final readonly class FixedHosts implements CurrentHosts
{
    private function __construct(private TenantIdentity $tenant, private InstanceAddresses $instance)
    {
    }

    /** The system tenant's, under the test environment's root domain (`https://auth.clavia.test`). */
    public static function system(): self
    {
        return self::of(TenantIdentity::system());
    }

    public static function of(TenantIdentity $tenant): self
    {
        return new self($tenant, TestTenancy::instance());
    }

    /** The system tenant's of an instance under another root domain, its issuer as given or derived. */
    public static function under(string $rootDomain, ?string $issuer = null): self
    {
        return new self(
            TenantIdentity::system(),
            InstanceAddresses::of($rootDomain, $issuer ?? 'https://auth.' . $rootDomain, 'auth.' . $rootDomain, null),
        );
    }

    #[\Override]
    public function hosts(): TenantHosts
    {
        return TenantHosts::of($this->tenant, $this->instance);
    }

    #[\Override]
    public function hostsFor(?CustomDomainName $domain): TenantHosts
    {
        return TenantHosts::of($this->tenant->reachedAt($domain), $this->instance);
    }
}
