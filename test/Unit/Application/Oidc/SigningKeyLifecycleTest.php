<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Oidc;

use Clavia\Application\Oidc\Keys\GenerateSigningKey;
use Clavia\Application\Oidc\Keys\ListSigningKeys;
use Clavia\Application\Oidc\Keys\NextSigningKeyAlreadyPrepared;
use Clavia\Application\Oidc\Keys\PrepareNextSigningKey;
use Clavia\Application\Oidc\Keys\PublishedSigningKey;
use Clavia\Application\Oidc\Keys\PublishSigningKeys;
use Clavia\Application\Oidc\Keys\RotateSigningKey;
use Clavia\Application\Oidc\Keys\SigningKeyAlreadyActive;
use Clavia\Domain\Oidc\Event\SigningKeyCreated;
use Clavia\Domain\Oidc\Event\SigningKeyRotated;
use Clavia\Domain\Oidc\SigningAlgorithm;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryDomainEvents;
use ClaviaTest\Support\Fake\InMemorySigningKeyCertificates;
use ClaviaTest\Support\Fake\InMemorySigningKeys;
use ClaviaTest\Support\Fake\InMemoryTransactionManager;
use PHPUnit\Framework\TestCase;

final class SigningKeyLifecycleTest extends TestCase
{
    private const int GRACE = 7200;

    private FrozenClock $clock;
    private InMemorySigningKeys $keys;
    private InMemoryDomainEvents $events;
    private InMemorySigningKeyCertificates $certificates;

    #[\Override]
    protected function setUp(): void
    {
        $this->clock = new FrozenClock('2026-01-15T10:00:00Z');
        $this->keys = new InMemorySigningKeys($this->clock);
        $this->events = new InMemoryDomainEvents();
        $this->certificates = new InMemorySigningKeyCertificates($this->keys);
    }

    public function testTheFirstKeyIsGeneratedActive(): void
    {
        $key = $this->generate()();

        self::assertTrue($key->isActive());
        self::assertSame($key->kid(), $this->keys->activeKey()->kid);
    }

    public function testGeneratingIsRefusedOnceAKeyIsActive(): void
    {
        $first = $this->generate()();

        try {
            $this->generate()();
            self::fail('A second key was generated.');
        } catch (SigningKeyAlreadyActive $refusal) {
            self::assertStringContainsString($first->kid(), $refusal->getMessage());
            self::assertStringContainsString('clavia keys:rotate', $refusal->getMessage());
        }

        self::assertCount(2, $this->keys->all(), 'The active key and its next key, nothing more.');
    }

    public function testTheFirstKeyComesWithANextKeyPublishedBesideIt(): void
    {
        $key = $this->generate()();

        $next = $this->keys->nextKey();
        self::assertNotNull($next);
        self::assertSame(
            [$key->kid(), $next->kid],
            array_map(static fn (PublishedSigningKey $published): string => $published->jwk->kid, $this->publish()()),
            'The active key first, then the next key.',
        );
    }

    public function testRotationPromotesTheNextKeyRetiresTheActiveOneAndMakesANewNextKey(): void
    {
        $old = $this->generate()();
        $promoted = $this->keys->nextKey()?->kid;
        $this->clock->advance(60);

        $rotation = $this->rotate()();

        self::assertSame($promoted, $rotation->active->kid(), 'The key relying parties already had takes over.');
        self::assertEquals($this->clock->now(), $rotation->active->activatedAt());
        self::assertSame($rotation->active->kid(), $this->keys->activeKey()->kid);
        self::assertSame($old->kid(), $rotation->retired?->kid());
        self::assertEquals($this->clock->now()->modify('+7200 seconds'), $rotation->retired?->publishedUntil());
        self::assertTrue($rotation->next->isNext());
        self::assertSame($rotation->next->kid(), $this->keys->nextKey()?->kid);
        self::assertSame(
            [$rotation->active->kid(), $rotation->next->kid(), $old->kid()],
            array_map(static fn (PublishedSigningKey $key): string => $key->jwk->kid, $this->publish()()),
        );
    }

    public function testWithNoNextKeyARotationSwitchesToAFreshKeyAtOnceAndMakesOne(): void
    {
        // A server upgraded with an active key, made before next keys existed.
        $old = $this->keys->create(SigningAlgorithm::RS256, $this->clock->now());

        $rotation = $this->rotate()();

        self::assertNotSame($old->kid(), $rotation->active->kid());
        self::assertSame($old->kid(), $rotation->retired?->kid());
        self::assertSame($rotation->next->kid(), $this->keys->nextKey()?->kid);
    }

    public function testANextKeyIsPreparedOnlyWhenThereIsNone(): void
    {
        $this->keys->create(SigningAlgorithm::RS256, $this->clock->now());

        $prepared = $this->prepare()();

        self::assertTrue($prepared->key->isNext());
        self::assertTrue($prepared->published);
        self::assertNotNull($prepared->certificate, 'Certified before it signs.');
        self::assertSame($prepared->key->kid(), $this->events->ofType(SigningKeyCreated::class)[0]->key->kid());
        try {
            $this->prepare()();
            self::fail('A second next key was prepared.');
        } catch (NextSigningKeyAlreadyPrepared $refusal) {
            self::assertStringContainsString($prepared->key->kid(), $refusal->getMessage());
        }
    }

    public function testGeneratingAndRotatingSayWhichKeysTookOver(): void
    {
        $old = $this->generate()();

        $rotation = $this->rotate()();

        $created = $this->events->ofType(SigningKeyCreated::class);
        self::assertSame($old->kid(), $created[0]->key->kid());
        self::assertTrue($created[1]->key->isNext(), 'The next key made beside it.');
        $rotated = $this->events->ofType(SigningKeyRotated::class)[0];
        self::assertSame($rotation->active->kid(), $rotated->active->kid());
        self::assertSame($old->kid(), $rotated->retired?->kid());
        self::assertSame($rotation->next->kid(), $rotated->next->kid());
    }

    public function testRotatingWithNoActiveKeySimplyCreatesOne(): void
    {
        $rotation = $this->rotate()();

        self::assertNull($rotation->retired);
        self::assertSame($rotation->active->kid(), $this->keys->activeKey()->kid);
    }

    public function testTheListingSaysWhichKeysAreStillPublished(): void
    {
        $first = $this->generate()();
        $this->rotate()();
        $this->clock->advance(self::GRACE);
        $this->rotate()();

        $listed = new ListSigningKeys($this->keys, $this->clock, $this->certificates)();

        self::assertCount(4, $listed);
        self::assertSame(
            ['next', 'active', 'retired', 'retired'],
            array_map(static fn ($entry): string => $entry->key->status()->value, $listed),
            'In the order the rotation moves them.',
        );
        self::assertSame([true, true, true, false], array_map(static fn ($entry): bool => $entry->published, $listed));
        self::assertSame($first->kid(), $listed[3]->key->kid());
    }

    public function testTheNextKeyIsCertifiedBeforeItSignsAndKeepsThatCertificateOncePromoted(): void
    {
        $first = $this->generate()();
        $given = $this->certificates->of($first->publicJwk);
        $next = $this->keys->nextKey();
        self::assertNotNull($given);
        self::assertNotNull($next);
        $pinned = $this->publish()()[1]->certificate;
        self::assertNotNull($pinned, 'A relying party that pins certificates can add the next one ahead of time.');

        $rotation = $this->rotate()();

        self::assertSame($next->kid, $rotation->active->kid());
        self::assertSame($pinned, $rotation->activeCertificate, 'The certificate it pinned is the one that signs now.');
        self::assertSame($given, $rotation->retiredCertificate, 'The replaced key keeps the certificate it was given.');
        self::assertNotNull($rotation->nextCertificate);
        self::assertSame(
            [$rotation->activeCertificate, $rotation->nextCertificate, $given],
            array_map(static fn (PublishedSigningKey $key) => $key->certificate, $this->publish()()),
        );
    }

    public function testAKeyRetiredBeforeItWasCertifiedIsPublishedWithoutOne(): void
    {
        // As a key retired before this server certified keys: it cannot sign one any more.
        $this->keys->create(SigningAlgorithm::RS256, $this->clock->now());
        $this->rotate()();

        $published = $this->publish()();

        self::assertNotNull($published[0]->certificate);
        self::assertNotNull($published[1]->certificate);
        self::assertNull($published[2]->certificate);
    }

    public function testTheGraceOutlastsEveryTokenTwiceOverPlusADay(): void
    {
        self::assertSame(3600 * 2 + 86_400, RotateSigningKey::grace(3600));
    }

    private function generate(): GenerateSigningKey
    {
        return new GenerateSigningKey(
            $this->keys,
            new InMemoryTransactionManager(),
            $this->clock,
            SigningAlgorithm::RS256,
            $this->events,
            $this->certificates,
        );
    }

    private function rotate(): RotateSigningKey
    {
        return new RotateSigningKey(
            $this->keys,
            new InMemoryTransactionManager(),
            $this->clock,
            SigningAlgorithm::RS256,
            self::GRACE,
            $this->events,
            $this->certificates,
        );
    }

    private function prepare(): PrepareNextSigningKey
    {
        return new PrepareNextSigningKey(
            $this->keys,
            new InMemoryTransactionManager(),
            $this->clock,
            SigningAlgorithm::RS256,
            $this->events,
            $this->certificates,
        );
    }

    private function publish(): PublishSigningKeys
    {
        return new PublishSigningKeys($this->keys, $this->certificates);
    }
}
