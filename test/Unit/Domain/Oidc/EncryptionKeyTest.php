<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Oidc;

use Clavia\Domain\Oidc\EncryptionJwk;
use Clavia\Domain\Oidc\EncryptionKey;
use Clavia\Domain\Oidc\EncryptionKeyStatus;
use Clavia\Domain\Shared\Base64Url;
use Clavia\Domain\Shared\InvalidValue;
use DateTimeImmutable;
use LogicException;
use PHPUnit\Framework\TestCase;

final class EncryptionKeyTest extends TestCase
{
    private DateTimeImmutable $now;

    #[\Override]
    protected function setUp(): void
    {
        $this->now = new DateTimeImmutable('2026-01-15T10:00:00Z');
    }

    public function testANextKeyIsPublishedAndPromotedToActive(): void
    {
        $key = EncryptionKey::prepare(self::jwk(), $this->now);
        self::assertTrue($key->isNext());
        self::assertTrue($key->isPublished());
        self::assertTrue($key->decryptsAt($this->now));

        $later = $this->now->modify('+1 day');
        $key->promote($later);

        self::assertTrue($key->isActive());
        self::assertEquals($later, $key->activatedAt());
    }

    public function testOnlyTheNextKeyIsPromoted(): void
    {
        $this->expectException(LogicException::class);
        EncryptionKey::activate(self::jwk(), $this->now)->promote($this->now);
    }

    public function testARetiredKeyLeavesTheJwksAndDecryptsForItsGraceOnly(): void
    {
        $key = EncryptionKey::activate(self::jwk(), $this->now);

        $key->retire($this->now, 3600);

        self::assertSame(EncryptionKeyStatus::Retired, $key->status());
        self::assertFalse($key->isPublished());
        self::assertEquals($this->now->modify('+3600 seconds'), $key->decryptsUntil());
        self::assertTrue($key->decryptsAt($this->now->modify('+3599 seconds')));
        self::assertFalse($key->decryptsAt($this->now->modify('+3600 seconds')));

        $key->retire($this->now->modify('+1 day'), 3600);
        self::assertEquals($this->now->modify('+3600 seconds'), $key->decryptsUntil(), 'Its grace was fixed once.');
    }

    public function testRetiringANextKeyChangesNothing(): void
    {
        $key = EncryptionKey::prepare(self::jwk(), $this->now);
        $key->retire($this->now, 60);

        self::assertTrue($key->isNext());
    }

    public function testAStoredKeyWhoseDatesContradictItsStatusIsRefused(): void
    {
        $refused = 0;
        foreach (
            [
                [EncryptionKeyStatus::Next, $this->now, null, null],
                [EncryptionKeyStatus::Active, null, null, null],
                [EncryptionKeyStatus::Active, $this->now, $this->now, null],
                [EncryptionKeyStatus::Retired, $this->now, $this->now, null],
            ] as [$status, $activated, $retired, $until]
        ) {
            try {
                EncryptionKey::reconstitute(self::jwk(), $status, $this->now, $activated, $retired, $until);
            } catch (InvalidValue) {
                ++$refused;
            }
        }

        self::assertSame(4, $refused);
        self::assertTrue(EncryptionKey::reconstitute(
            self::jwk(),
            EncryptionKeyStatus::Retired,
            $this->now,
            $this->now,
            $this->now,
            $this->now,
        )->decryptsUntil() !== null);
    }

    private static function jwk(): EncryptionJwk
    {
        return EncryptionJwk::rsa(random_bytes(256), Base64Url::decode('AQAB'));
    }
}
