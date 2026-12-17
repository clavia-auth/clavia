<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Tenancy;

use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\SecretGenerator;
use Clavia\Domain\Tenancy\CustomDomain;
use Clavia\Domain\Tenancy\CustomDomainId;
use Clavia\Domain\Tenancy\CustomDomainName;
use Clavia\Domain\Tenancy\CustomDomainStatus;
use Clavia\Domain\Tenancy\InstanceAddresses;
use Clavia\Domain\Tenancy\TenantHosts;
use Clavia\Domain\Tenancy\TenantIdentity;
use ClaviaTest\Support\Fake\SeededRandomSource;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** docs/design/multi-tenancy-organisations.md §2, *Custom domains*, §5.4. */
final class CustomDomainTest extends TestCase
{
    /** @return iterable<string, array{string}> */
    public static function noHosts(): iterable
    {
        yield 'one label' => ['localhost'];
        yield 'an IPv4 address' => ['203.0.113.7'];
        yield 'a trailing dot' => ['login.acme.example.'];
        yield 'a leading hyphen' => ['-login.acme.example'];
        yield 'a trailing hyphen' => ['login-.acme.example'];
        yield 'an empty label' => ['login..acme.example'];
        yield 'a label of 64' => [str_repeat('a', 64) . '.example'];
        yield 'a port' => ['login.acme.example:443'];
        yield 'an underscore' => ['_login.acme.example'];
        yield 'a wildcard' => ['*.acme.example'];
        yield 'a space' => ['login .acme.example'];
        yield 'too long' => [str_repeat('a.', 127) . 'example'];
        yield 'empty' => [''];
    }

    #[DataProvider('noHosts')]
    public function testANameIsAHostName(string $name): void
    {
        $this->expectException(InvalidValue::class);
        CustomDomainName::fromString($name);
    }

    public function testANameIsKeptInLowerCase(): void
    {
        self::assertSame('login.acme.example', CustomDomainName::fromString('Login.ACME.example')->value);
        self::assertSame('xn--bcher-kva.example', CustomDomainName::fromString('xn--bcher-kva.example')->value);
        self::assertTrue(CustomDomainName::fromString('auth.clavia.test')->isWithin('clavia.test'));
        self::assertTrue(CustomDomainName::fromString('clavia.test')->isWithin('Clavia.test'));
        self::assertFalse(CustomDomainName::fromString('evilclavia.test')->isWithin('clavia.test'));
        self::assertTrue(CustomDomainName::same(null, null));
        self::assertFalse(CustomDomainName::same(CustomDomainName::fromString('a.example'), null));
    }

    public function testADomainIsPendingUntilItsRecordIsFound(): void
    {
        $domain = self::aDomain();

        self::assertSame(CustomDomainStatus::Pending, $domain->status());
        self::assertFalse($domain->serves());
        self::assertSame('_clavia-challenge.login.acme.example', $domain->recordName());
        self::assertMatchesRegularExpression('/^clavia-domain-verification=[A-Za-z0-9]{32}$/D', $domain->challenge);
        self::assertFalse($domain->isProvenBy([]));
        self::assertFalse($domain->isProvenBy(['clavia-domain-verification=another', 'v=spf1 -all']));
        self::assertTrue($domain->isProvenBy(['v=spf1 -all', $domain->challenge]));
        self::assertSame($domain, $domain->checked(false, new DateTimeImmutable()), 'Only verification proves it.');
    }

    public function testAVerifiedDomainLapsesAfterSevenDaysWithoutItsRecord(): void
    {
        $at = new DateTimeImmutable('2026-12-17T03:30:00Z');
        $verified = self::aDomain()->verified($at);
        self::assertTrue($verified->serves());

        $failing = $verified->checked(false, $at->modify('+1 day'));
        self::assertTrue($failing->serves());
        self::assertEquals($at->modify('+1 day'), $failing->failingSince);
        $still = $failing->checked(false, $at->modify('+7 days 23 hours'));
        self::assertTrue($still->serves(), 'Six days and 23 hours.');
        self::assertEquals($at->modify('+1 day'), $still->failingSince, 'Since it first went missing.');
        self::assertNull($still->checked(true, $at->modify('+8 days'))->failingSince, 'Found again.');

        $lapsed = $still->checked(false, $at->modify('+8 days'));
        self::assertSame(CustomDomainStatus::Lapsed, $lapsed->status());
        self::assertFalse($lapsed->serves());
        self::assertSame($lapsed, $lapsed->checked(true, $at->modify('+9 days')), 'Only verification brings it back.');

        $again = $lapsed->verified($at->modify('+9 days'));
        self::assertSame(CustomDomainStatus::Verified, $again->status());
        self::assertNull($again->failingSince);
        self::assertNull($again->lapsedAt);
    }

    /** §10, question 1: reached at a custom domain, the tenant's sign-in addresses are the domain's alone. */
    public function testATenantReachedAtADomainHasItsSignInAddressesThere(): void
    {
        $instance = InstanceAddresses::of('clavia.test', 'https://auth.clavia.test', 'auth.clavia.test', null);
        $domain = CustomDomainName::fromString('login.acme.example');
        $own = TenantHosts::of(TenantIdentity::system(), $instance);
        $there = TenantHosts::of(TenantIdentity::system()->reachedAt($domain), $instance);

        self::assertSame('https://login.acme.example', $there->issuer);
        self::assertSame('login.acme.example', $there->authHost);
        self::assertSame('login.acme.example', $there->relyingPartyId);
        self::assertSame('https://login.acme.example', $there->webauthnOrigin);
        self::assertSame($domain, $there->customDomain);
        self::assertSame($own->managementHost, $there->managementHost);
        self::assertSame($own->managementApiAudience, $there->managementApiAudience);
        self::assertSame($own->scimBaseUrl, $there->scimBaseUrl);
        self::assertTrue(TenantIdentity::system()->reachedAt($domain)->equals(TenantIdentity::system()));
        self::assertNull($own->customDomain);
    }

    private static function aDomain(): CustomDomain
    {
        $random = new SeededRandomSource(518);

        return CustomDomain::add(
            CustomDomainId::generate($random),
            CustomDomainName::fromString('login.acme.example'),
            new SecretGenerator($random),
            new DateTimeImmutable('2026-12-16T09:00:00Z'),
        );
    }
}
