<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Oidc;

use Clavia\Domain\Oidc\SigningKey;
use Clavia\Domain\Oidc\SigningKeyStatus;
use Clavia\Domain\Shared\InvalidValue;
use ClaviaTest\Support\TestSigningKeys;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SigningKeyTest extends TestCase
{
    public function testANewKeySignsAndIsPublishedForAsLongAsItDoes(): void
    {
        $key = SigningKey::activate(TestSigningKeys::publicJwk(), $this->at('10:00:00'));

        self::assertTrue($key->isActive());
        self::assertSame(SigningKeyStatus::Active, $key->status());
        self::assertNull($key->retiredAt());
        self::assertNull($key->publishedUntil());
        self::assertTrue($key->isPublishedAt($this->at('10:00:00')->modify('+10 years')));
        self::assertSame(TestSigningKeys::publicJwk()->kid, $key->kid());
    }

    public function testARetiredKeyStaysPublishedForItsGraceAndNotASecondLonger(): void
    {
        $key = SigningKey::activate(TestSigningKeys::publicJwk(), $this->at('10:00:00'));

        $key->retire($this->at('11:00:00'), 3600);

        self::assertFalse($key->isActive());
        self::assertEquals($this->at('11:00:00'), $key->retiredAt());
        self::assertEquals($this->at('12:00:00'), $key->publishedUntil());
        self::assertTrue($key->isPublishedAt($this->at('11:59:59')));
        self::assertFalse($key->isPublishedAt($this->at('12:00:00')));
    }

    public function testRetiringAgainDoesNotReopenThePublicationWindow(): void
    {
        $key = SigningKey::activate(TestSigningKeys::publicJwk(), $this->at('10:00:00'));
        $key->retire($this->at('11:00:00'), 60);

        $key->retire($this->at('11:00:30'), 86_400);

        self::assertEquals($this->at('11:00:00'), $key->retiredAt());
        self::assertEquals($this->at('11:01:00'), $key->publishedUntil());
    }

    public function testANextKeyIsPublishedFromTheStartAndSignsOnlyOncePromoted(): void
    {
        $key = SigningKey::prepare(TestSigningKeys::publicJwk(), $this->at('10:00:00'));

        self::assertTrue($key->isNext());
        self::assertFalse($key->isActive());
        self::assertNull($key->activatedAt());
        self::assertTrue($key->isPublishedAt($this->at('10:00:00')), 'Relying parties can add it before it signs.');

        $key->retire($this->at('10:30:00'), 60);
        self::assertTrue($key->isNext(), 'Only the active key retires: a next key has never signed.');

        $key->promote($this->at('11:00:00'));
        self::assertTrue($key->isActive());
        self::assertEquals($this->at('11:00:00'), $key->activatedAt());
        self::assertEquals($this->at('10:00:00'), $key->createdAt);
    }

    public function testOnlyTheActiveKeySaysWhenARotationNowWouldRetireIt(): void
    {
        // #431: told ahead, what `retire()` would fix.
        $active = SigningKey::activate(TestSigningKeys::publicJwk(), $this->at('10:00:00'));
        $next = SigningKey::prepare(TestSigningKeys::publicJwk(), $this->at('10:00:00'));

        $foretold = $active->publishedUntilIfRetiredAt($this->at('11:00:00'), 3600);
        $active->retire($this->at('11:00:00'), 3600);

        self::assertEquals($this->at('12:00:00'), $foretold);
        self::assertEquals($foretold, $active->publishedUntil());
        self::assertNull($active->publishedUntilIfRetiredAt($this->at('11:30:00'), 3600), 'Retired already.');
        self::assertNull($next->publishedUntilIfRetiredAt($this->at('11:00:00'), 3600), 'A rotation promotes it.');
    }

    public function testAKeySignedFromItsActivationToItsRetirementItsRevocationOrNow(): void
    {
        $now = $this->at('15:00:00');
        $active = SigningKey::activate(TestSigningKeys::publicJwk(), $this->at('10:00:00'));
        self::assertEquals([$this->at('10:00:00'), $now], $active->signingWindow($now), 'Still signing.');

        $retired = SigningKey::activate(TestSigningKeys::publicJwk(), $this->at('10:00:00'));
        $retired->retire($this->at('11:00:00'), 86_400);
        $retired->revoke($this->at('12:00:00'));
        self::assertEquals([$this->at('10:00:00'), $this->at('11:00:00')], $retired->signingWindow($now));

        $revokedWhileActive = SigningKey::activate(TestSigningKeys::publicJwk(), $this->at('10:00:00'));
        $revokedWhileActive->revoke($this->at('12:00:00'));
        self::assertEquals([$this->at('10:00:00'), $this->at('12:00:00')], $revokedWhileActive->signingWindow($now));

        $next = SigningKey::prepare(TestSigningKeys::publicJwk(), $this->at('10:00:00'));
        self::assertNull($next->signingWindow($now), 'It never signed.');
        $next->revoke($this->at('12:00:00'));
        self::assertNull($next->signingWindow($now));
    }

    public function testOnlyTheNextKeyIsPromoted(): void
    {
        $active = SigningKey::activate(TestSigningKeys::publicJwk(), $this->at('10:00:00'));

        $this->expectException(\LogicException::class);

        $active->promote($this->at('11:00:00'));
    }

    public function testAKeyCreatedActiveWasActivatedWhenItWasCreated(): void
    {
        $key = SigningKey::activate(TestSigningKeys::publicJwk(), $this->at('10:00:00'));

        self::assertEquals($this->at('10:00:00'), $key->activatedAt());
    }

    public function testARevokedKeyLeavesTheJwksAtOnceAndForGood(): void
    {
        $key = SigningKey::activate(TestSigningKeys::publicJwk(), $this->at('10:00:00'));
        $key->retire($this->at('11:00:00'), 86_400);

        $key->revoke($this->at('12:00:00'));

        self::assertTrue($key->isRevoked());
        self::assertEquals($this->at('12:00:00'), $key->revokedAt());
        self::assertEquals($this->at('12:00:00'), $key->publishedUntil(), 'Not at the end of its grace.');
        self::assertEquals($this->at('11:00:00'), $key->retiredAt(), 'What it was, kept.');
        self::assertFalse($key->isPublishedAt($this->at('11:59:59')), 'Never published again, whatever the clock.');
        self::assertFalse($key->isPublishedAt($this->at('12:00:00')));

        $key->revoke($this->at('13:00:00'));
        self::assertEquals($this->at('12:00:00'), $key->revokedAt(), 'Revoking twice keeps the first instant.');
        $key->retire($this->at('14:00:00'), 60);
        self::assertTrue($key->isRevoked(), 'A revoked key is never retired.');
    }

    public function testARevokedNextKeyIsNeverPromoted(): void
    {
        $key = SigningKey::prepare(TestSigningKeys::publicJwk(), $this->at('10:00:00'));
        $key->revoke($this->at('11:00:00'));

        self::assertNull($key->activatedAt(), 'It never signed.');
        $this->expectException(\LogicException::class);

        $key->promote($this->at('12:00:00'));
    }

    public function testARevokedKeyIsReadBackWithWhatItWas(): void
    {
        $key = SigningKey::reconstitute(
            TestSigningKeys::publicJwk(),
            SigningKeyStatus::Revoked,
            $this->at('10:00:00'),
            $this->at('10:00:00'),
            null,
            $this->at('11:00:00'),
            $this->at('11:00:00'),
        );

        self::assertTrue($key->isRevoked());
        self::assertNull($key->retiredAt(), 'It was active when it was revoked.');
    }

    #[DataProvider('contradictions')]
    public function testStoredDatesMustAgreeWithTheStatus(
        SigningKeyStatus $status,
        ?string $activatedAt,
        ?string $retiredAt,
        ?string $publishedUntil,
        ?string $revokedAt = null,
    ): void {
        $this->expectException(InvalidValue::class);

        SigningKey::reconstitute(
            TestSigningKeys::publicJwk(),
            $status,
            $this->at('10:00:00'),
            $activatedAt === null ? null : $this->at($activatedAt),
            $retiredAt === null ? null : $this->at($retiredAt),
            $publishedUntil === null ? null : $this->at($publishedUntil),
            $revokedAt === null ? null : $this->at($revokedAt),
        );
    }

    /**
     * @return iterable<string, array{0: SigningKeyStatus, 1: string|null, 2: string|null, 3: string|null, 4?: string}>
     */
    public static function contradictions(): iterable
    {
        yield 'a next key that was activated' => [SigningKeyStatus::Next, '10:00:00', null, null];
        yield 'a next key with a retirement' => [SigningKeyStatus::Next, null, '11:00:00', '12:00:00'];
        yield 'an active key never activated' => [SigningKeyStatus::Active, null, null, null];
        yield 'an active key with a retirement' => [SigningKeyStatus::Active, '10:00:00', '11:00:00', null];
        yield 'an active key with a publication end' => [SigningKeyStatus::Active, '10:00:00', null, '12:00:00'];
        yield 'a retired key with neither date' => [SigningKeyStatus::Retired, '10:00:00', null, null];
        yield 'a retired key with no publication end' => [SigningKeyStatus::Retired, '10:00:00', '11:00:00', null];
        yield 'a retired key never activated' => [SigningKeyStatus::Retired, null, '11:00:00', '12:00:00'];
        yield 'a retired key with a revocation' => [
            SigningKeyStatus::Retired,
            '10:00:00',
            '11:00:00',
            '12:00:00',
            '12:00:00',
        ];
        yield 'a revoked key never revoked' => [SigningKeyStatus::Revoked, '10:00:00', '11:00:00', '12:00:00'];
        yield 'a revoked key still published after it' => [
            SigningKeyStatus::Revoked,
            '10:00:00',
            '11:00:00',
            '13:00:00',
            '12:00:00',
        ];
    }

    private function at(string $time): DateTimeImmutable
    {
        return new DateTimeImmutable('2026-01-15T' . $time . 'Z');
    }
}
