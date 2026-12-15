<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Identity;

use Clavia\Domain\Identity\User;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Identity\UserQuery;
use Clavia\Domain\Shared\InvalidValue;
use ClaviaTest\Support\Fake\SeededRandomSource;
use DateTimeImmutable;
use PHPUnit\Framework\TestCase;

final class UserQueryTest extends TestCase
{
    public function testNoConditionListsEveryAccount(): void
    {
        self::assertTrue(new UserQuery()->matches(self::createdAt('2026-03-02T00:00:00Z')));
    }

    public function testThePeriodTakesItsStartAndLeavesItsEnd(): void
    {
        $week = new UserQuery(
            new DateTimeImmutable('2026-03-02T00:00:00Z'),
            new DateTimeImmutable('2026-03-09T00:00:00Z'),
        );

        self::assertFalse($week->matches(self::createdAt('2026-03-01T23:59:59.999999Z')));
        self::assertTrue($week->matches(self::createdAt('2026-03-02T00:00:00Z')));
        self::assertTrue($week->matches(self::createdAt('2026-03-08T23:59:59.999999Z')));
        self::assertFalse($week->matches(self::createdAt('2026-03-09T00:00:00Z')));
    }

    public function testInstantsCompareWhateverTheirOffset(): void
    {
        $since = new UserQuery(createdSince: new DateTimeImmutable('2026-03-02T01:00:00+01:00'));

        self::assertTrue($since->matches(self::createdAt('2026-03-02T00:00:00Z')));
        self::assertFalse($since->matches(self::createdAt('2026-03-01T23:59:59Z')));
    }

    public function testAPeriodEndingBeforeItStartsIsRefused(): void
    {
        $this->expectException(InvalidValue::class);

        new UserQuery(new DateTimeImmutable('2026-03-09T00:00:00Z'), new DateTimeImmutable('2026-03-02T00:00:00Z'));
    }

    public function testAnEmptyPeriodIsRefused(): void
    {
        $this->expectException(InvalidValue::class);

        new UserQuery(new DateTimeImmutable('2026-03-02T00:00:00Z'), new DateTimeImmutable('2026-03-02T00:00:00Z'));
    }

    private static function createdAt(string $instant): User
    {
        return User::register(
            UserId::generate(new SeededRandomSource(1)),
            'ada@clavia.dev',
            null,
            new DateTimeImmutable($instant),
        );
    }
}
