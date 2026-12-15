<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Tenancy;

use Clavia\Application\Tenancy\NoTenantInScope;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\TestTenancy;
use LogicException;
use PHPUnit\Framework\TestCase;
use RuntimeException;

/** docs/design/multi-tenancy.md §2, §7 rule 2: no work outside a tenant's scope. */
final class TenantScopeTest extends TestCase
{
    public function testOutsideAScopeNothingAnswers(): void
    {
        $scope = TestTenancy::scope();

        self::assertNull($scope->entered());
        $refused = 0;
        foreach ([$scope->current(...), $scope->hosts(...)] as $ask) {
            try {
                $ask();
            } catch (NoTenantInScope) {
                ++$refused;
            }
        }
        self::assertSame(2, $refused, 'Neither the tenant nor its hosts are answered outside a scope.');
    }

    public function testTheWorkRunsInTheTenantAndTheScopeEndsWithItWhateverItThrows(): void
    {
        $scope = TestTenancy::scope();
        $acme = self::acme();

        $hosts = $scope->within(
            $acme,
            static fn (): string => (string) $scope->current()->slug?->value . ' ' . $scope->hosts()->issuer,
        );

        self::assertSame('acme https://auth.acme.clavia.test', $hosts);
        self::assertNull($scope->entered());

        try {
            $scope->within($acme, static function (): never {
                throw new RuntimeException('The work failed.');
            });
        } catch (RuntimeException) {
        }
        self::assertNull($scope->entered(), 'The scope ends even when the work throws.');
    }

    public function testTheSystemTenantMayEnterAnotherAndGetsItsOwnScopeBack(): void
    {
        $scope = TestTenancy::scope();

        $seen = $scope->within(TenantIdentity::system(), static function () use ($scope): array {
            $inner = $scope->within(self::acme(), static fn (): string => $scope->hosts()->authHost);

            return [$inner, $scope->hosts()->authHost];
        });

        self::assertSame(['auth.acme.clavia.test', 'auth.clavia.test'], $seen);
    }

    public function testATenantsWorkNeverEntersAnotherTenantsScope(): void
    {
        $scope = TestTenancy::scope();
        $other = TenantIdentity::of(
            TenantId::fromString('0b7e5d4c-3a29-4f18-9e07-d6c5b4a39281'),
            TenantSlug::fromString('globex'),
        );

        $again = static fn (): string => $scope->within(self::acme(), static fn (): string => 'same');
        self::assertSame('same', $scope->within(self::acme(), $again));

        $this->expectException(LogicException::class);
        $leak = static fn (): string => $scope->within($other, static fn (): string => 'leaked');
        $scope->within(self::acme(), $leak);
    }

    private static function acme(): TenantIdentity
    {
        return TenantIdentity::of(
            TenantId::fromString('6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b'),
            TenantSlug::fromString('acme'),
        );
    }
}
