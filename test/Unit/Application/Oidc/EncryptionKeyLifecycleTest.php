<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Oidc;

use Clavia\Application\Oidc\Keys\EncryptionKeyAlreadyActive;
use Clavia\Application\Oidc\Keys\GenerateEncryptionKeys;
use Clavia\Application\Oidc\Keys\ListEncryptionKeys;
use Clavia\Application\Oidc\Keys\NextEncryptionKeyAlreadyPrepared;
use Clavia\Application\Oidc\Keys\PrepareNextEncryptionKey;
use Clavia\Application\Oidc\Keys\PublishEncryptionKeys;
use Clavia\Application\Oidc\Keys\RotateEncryptionKey;
use Clavia\Domain\Oidc\EncryptionJwk;
use Clavia\Domain\Oidc\EncryptionKeyStatus;
use Clavia\Domain\Oidc\Event\EncryptionKeyCreated;
use Clavia\Domain\Oidc\Event\EncryptionKeyRotated;
use ClaviaTest\Support\ClientEncryption;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryDomainEvents;
use ClaviaTest\Support\Fake\InMemoryEncryptionKeys;
use ClaviaTest\Support\Fake\InMemoryTransactionManager;
use PHPUnit\Framework\TestCase;

/** Generating, preparing, rotating and listing the encryption keys (docs/design/encrypted-request-objects.md §5.1). */
final class EncryptionKeyLifecycleTest extends TestCase
{
    private const int GRACE = 7200;

    private FrozenClock $clock;
    private InMemoryEncryptionKeys $keys;
    private InMemoryDomainEvents $events;
    private InMemoryTransactionManager $transactions;

    #[\Override]
    protected function setUp(): void
    {
        $this->clock = new FrozenClock('2026-01-15T10:00:00Z');
        $this->keys = new InMemoryEncryptionKeys($this->clock);
        $this->events = new InMemoryDomainEvents();
        $this->transactions = new InMemoryTransactionManager();
    }

    public function testGeneratingMakesAnActiveKeyAndANextOne(): void
    {
        $key = $this->generate()();

        self::assertTrue($key->isActive());
        $published = array_map(
            static fn (EncryptionJwk $jwk): string => $jwk->kid,
            new PublishEncryptionKeys($this->keys)(),
        );
        self::assertCount(2, $published);
        self::assertSame($key->kid(), $published[0], 'The active key first.');
        self::assertCount(2, $this->events->ofType(EncryptionKeyCreated::class));
    }

    public function testGeneratingAgainIsRefused(): void
    {
        $this->generate()();

        $this->expectException(EncryptionKeyAlreadyActive::class);
        $this->generate()();
    }

    public function testANextKeyIsPreparedOnceOnly(): void
    {
        $key = $this->prepare()();
        self::assertTrue($key->isNext());
        self::assertCount(1, $this->events->ofType(EncryptionKeyCreated::class));

        $this->expectException(NextEncryptionKeyAlreadyPrepared::class);
        $this->prepare()();
    }

    public function testARotationPromotesTheNextKeyRetiresTheActiveOneAndPreparesAnother(): void
    {
        $active = $this->generate()();
        $next = $this->keys->lockNext();
        self::assertNotNull($next);
        $encrypted = $this->encryptedTo($active->publicJwk);
        $this->clock->advance(60);

        $rotation = $this->rotate()();

        self::assertSame($next->kid(), $rotation->active->kid());
        $retired = $rotation->retired;
        self::assertNotNull($retired);
        self::assertSame($active->kid(), $retired->kid());
        self::assertEquals($this->clock->now()->modify('+7200 seconds'), $retired->decryptsUntil());
        self::assertNotSame($next->kid(), $rotation->next->kid());
        self::assertSame('content-key', $this->keys->decryptKey($active->kid(), $encrypted), 'Within its grace.');
        $event = $this->events->ofType(EncryptionKeyRotated::class)[0] ?? null;
        self::assertNotNull($event);
        self::assertSame($active->kid(), $event->retired?->kid());

        $listed = new ListEncryptionKeys($this->keys, $this->clock)();
        self::assertSame(
            [EncryptionKeyStatus::Next, EncryptionKeyStatus::Active, EncryptionKeyStatus::Retired],
            array_map(static fn ($l): EncryptionKeyStatus => $l->key->status(), $listed),
        );
        self::assertSame([true, true, false], array_map(static fn ($l): bool => $l->published, $listed));
        self::assertSame([true, true, true], array_map(static fn ($l): bool => $l->decrypts, $listed));

        $this->clock->advance(self::GRACE);
        self::assertFalse(new ListEncryptionKeys($this->keys, $this->clock)()[2]->decrypts);
    }

    public function testRotatingWithNoKeyMakesAnActiveOneAndANextOne(): void
    {
        $rotation = $this->rotate()();

        self::assertTrue($rotation->active->isActive());
        self::assertNull($rotation->retired);
        self::assertTrue($rotation->next->isNext());
    }

    private function generate(): GenerateEncryptionKeys
    {
        return new GenerateEncryptionKeys($this->keys, $this->transactions, $this->clock, $this->events);
    }

    private function prepare(): PrepareNextEncryptionKey
    {
        return new PrepareNextEncryptionKey($this->keys, $this->transactions, $this->clock, $this->events);
    }

    private function rotate(): RotateEncryptionKey
    {
        return new RotateEncryptionKey($this->keys, $this->transactions, $this->clock, self::GRACE, $this->events);
    }

    private function encryptedTo(EncryptionJwk $jwk): string
    {
        return ClientEncryption::encryptTo($jwk, 'content-key');
    }
}
