<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Tenancy\CustomDomainName;
use Clavia\Domain\Tenancy\CustomDomainRepository;
use Clavia\Domain\Tenancy\InstanceAddresses;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantRepository;
use Clavia\Domain\Tenancy\TenantSlug;

/**
 * Which tenant a host or a slug names (docs/design/multi-tenancy.md §5.1, §5.2).
 *
 * A host selects a tenant only by being, exactly, one Clavia derives: the system tenant's
 * `auth.{root}`, `management.{root}` and its issuer's host, or `auth.{slug}.{root}` and
 * `management.{slug}.{root}` of a tenant that exists. Hosts are compared ignoring case (RFC 3986
 * §3.2.2) and nothing else: a trailing dot, a port, another label or a label no slug can be names
 * no tenant. Nothing is built from the host itself; the caller is answered with the tenant, whose
 * addresses come from its own record.
 *
 * The system tenant is known without reading the database: only another tenant's host is looked up.
 *
 * With custom domains on (`CLAVIA_CUSTOM_DOMAINS`, docs/design/multi-tenancy-organisations.md §5.4), a host
 * outside the root domain names the tenant one of whose domains it is, verified and not lapsed, and the
 * tenant is answered as reached there ({@see TenantIdentity::reachedAt()}), so that the work's addresses are
 * that host's. Off, such a host names nothing, whatever the table holds.
 */
final readonly class ResolveTenant
{
    public function __construct(
        private TenantRepository $tenants,
        private InstanceAddresses $instance,
        private CustomDomainRepository $customDomains,
        private bool $customDomainsOn,
    ) {
    }

    /** The tenant a request's host names, or null when it names none. */
    public function byHost(string $host): ?TenantIdentity
    {
        $host = strtolower($host);
        $root = '.' . $this->instance->rootDomain;

        if (
            $host === 'auth' . $root
            || $host === 'management' . $root
            || $host === $this->instance->issuerHost
        ) {
            return TenantIdentity::system();
        }
        if (! str_ends_with($host, $root)) {
            return $this->byCustomDomain($host);
        }
        $labels = explode('.', substr($host, 0, -strlen($root)));
        if (count($labels) !== 2 || ($labels[0] !== 'auth' && $labels[0] !== 'management')) {
            return null;
        }

        return $this->bySlug($labels[1]);
    }

    /** The tenant a custom domain serves, as reached there, or null when none does or custom domains are off. */
    private function byCustomDomain(string $host): ?TenantIdentity
    {
        if (! $this->customDomainsOn) {
            return null;
        }
        try {
            $domain = CustomDomainName::fromString($host);
        } catch (InvalidValue) {
            return null;
        }
        $tenant = $this->customDomains->tenantServedAt($domain);

        return $tenant === null ? null : $this->tenants->find($tenant)?->identity()->reachedAt($domain);
    }

    /** The tenant a slug names, or null when it names none or is no slug at all. */
    public function bySlug(string $slug): ?TenantIdentity
    {
        try {
            $slug = TenantSlug::fromString($slug);
        } catch (InvalidValue) {
            return null;
        }

        return $this->tenants->bySlug($slug)?->identity();
    }
}
