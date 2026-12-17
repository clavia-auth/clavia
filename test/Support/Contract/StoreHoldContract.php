<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Application\Port\StoreHeld;
use Clavia\Application\Port\StoreHold;
use Clavia\Domain\Authorization\StoreId;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;

/** What every {@see StoreHold} does: one process holds a store at a time, and lets it go however its work ends. */
trait StoreHoldContract
{
    abstract protected function hold(): StoreHold;

    /** Another process's hold on the same stores. */
    abstract protected function holdElsewhere(): StoreHold;

    #[Test]
    public function theWorkRunsHoldingTheStoreAndItsResultIsReturned(): void
    {
        self::assertSame('done', $this->hold()->exclusively(self::documents(), 0, static fn (): string => 'done'));
    }

    #[Test]
    public function aStoreHeldElsewhereIsRefusedAndTheWorkDoesNotRun(): void
    {
        $ran = false;
        $refused = $this->holdElsewhere()->exclusively(
            self::documents(),
            0,
            function () use (&$ran): bool {
                try {
                    $this->hold()->exclusively(self::documents(), 0, static function () use (&$ran): void {
                        $ran = true;
                    });
                } catch (StoreHeld) {
                    return true;
                }

                return false;
            },
        );

        self::assertTrue($refused);
        self::assertFalse($ran);
    }

    #[Test]
    public function anotherStoreIsNotHeldWithIt(): void
    {
        $ran = false;
        $this->holdElsewhere()->exclusively(self::documents(), 0, function () use (&$ran): void {
            $this->hold()->exclusively(self::invoices(), 0, static function () use (&$ran): void {
                $ran = true;
            });
        });

        self::assertTrue($ran);
    }

    #[Test]
    public function theStoreIsLetGoWhenTheWorkEndsHoweverItEnds(): void
    {
        $this->hold()->exclusively(self::documents(), 0, static fn (): null => null);
        self::assertSame('free', $this->freeElsewhere());

        try {
            $this->hold()->exclusively(self::documents(), 0, static function (): never {
                throw new RuntimeException('The engine did not answer.');
            });
            self::fail('The work failed.');
        } catch (RuntimeException $failure) {
            self::assertSame('The engine did not answer.', $failure->getMessage());
        }
        self::assertSame('free', $this->freeElsewhere());
    }

    /** What another process finds when it takes the documents' store. */
    private function freeElsewhere(): string
    {
        return $this->holdElsewhere()->exclusively(self::documents(), 0, static fn (): string => 'free');
    }

    private static function documents(): StoreId
    {
        return StoreId::fromString('01JAAAAAAAAAAAAAAAAAAAAAAA');
    }

    private static function invoices(): StoreId
    {
        return StoreId::fromString('01JBBBBBBBBBBBBBBBBBBBBBBB');
    }
}
