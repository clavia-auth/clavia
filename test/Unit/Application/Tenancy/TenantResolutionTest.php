<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Tenancy;

use Clavia\Application\Tenancy\ResolveTenant;
use Clavia\Domain\Tenancy\InstanceAddresses;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryTenantRepository;
use ClaviaTest\Support\Fake\SeededRandomSource;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * docs/design/multi-tenancy.md §5.1, §7 rule 1: a host selects a tenant only by being one Clavia
 * derives; nothing else names one.
 */
final class TenantResolutionTest extends TestCase
{
    private ResolveTenant $resolve;

    private Tenant $acme;

    #[\Override]
    protected function setUp(): void
    {
        $tenants = new InMemoryTenantRepository();
        $this->acme = Tenant::create(
            TenantSlug::fromString('acme'),
            TenantName::fromString('Acme'),
            new FrozenClock(),
            new SeededRandomSource(479),
        );
        $tenants->add($this->acme);
        $this->resolve = new ResolveTenant(
            $tenants,
            InstanceAddresses::of('clavia.test', 'https://login.clavia.test:8443', 'clavia.test', null),
        );
    }

    /** @return iterable<string, array{string}> */
    public static function systemHosts(): iterable
    {
        yield 'the sign-in host' => ['auth.clavia.test'];
        yield 'the management host' => ['management.clavia.test'];
        yield 'the issuer\'s own host' => ['login.clavia.test'];
        yield 'in another case' => ['AUTH.Clavia.Test'];
    }

    #[DataProvider('systemHosts')]
    public function testTheInstancesOwnHostsAreTheSystemTenants(string $host): void
    {
        self::assertTrue($this->resolve->byHost($host)?->isSystem());
    }

    public function testATenantsTwoHostsAreItsOwn(): void
    {
        foreach (['auth.acme.clavia.test', 'management.acme.clavia.test', 'Auth.ACME.clavia.test'] as $host) {
            $tenant = $this->resolve->byHost($host);
            self::assertNotNull($tenant, $host);
            self::assertTrue($tenant->id->equals($this->acme->id), $host);
        }
        self::assertTrue($this->resolve->bySlug('acme')?->id->equals($this->acme->id));
    }

    /** @return iterable<string, array{string}> */
    public static function hostsOfNoTenant(): iterable
    {
        yield 'a trailing dot' => ['auth.clavia.test.'];
        yield 'a port' => ['auth.clavia.test:443'];
        yield 'a tenant\'s host with a trailing dot' => ['auth.acme.clavia.test.'];
        yield 'an extra label' => ['auth.x.acme.clavia.test'];
        yield 'a tenant without its surface' => ['acme.clavia.test'];
        yield 'another surface' => ['api.acme.clavia.test'];
        yield 'the root alone' => ['clavia.test'];
        yield 'a slug no tenant has' => ['auth.globex.clavia.test'];
        yield 'a reserved label' => ['auth.www.clavia.test'];
        yield 'a punycode label' => ['auth.xn--acm-ana.clavia.test'];
        yield 'another domain' => ['auth.attacker.example'];
        yield 'the root as a suffix of another' => ['auth.acme.evilclavia.test'];
        yield 'empty' => [''];
        yield 'an IP address' => ['203.0.113.7'];
    }

    #[DataProvider('hostsOfNoTenant')]
    public function testAnyOtherHostNamesNoTenant(string $host): void
    {
        self::assertNull($this->resolve->byHost($host));
    }

    public function testASlugThatIsNoSlugNamesNoTenant(): void
    {
        self::assertNull($this->resolve->bySlug(''));
        self::assertNull($this->resolve->bySlug('system'));
        self::assertNull($this->resolve->bySlug('ACME'));
        self::assertNull($this->resolve->bySlug('globex'));
    }
}
