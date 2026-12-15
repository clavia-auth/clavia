<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Domain\Client\Registration\InitialAccessToken;
use Clavia\Domain\Client\Registration\InitialAccessTokenId;
use Clavia\Domain\Client\Registration\InitialAccessTokenRepository;
use Clavia\Domain\Client\Registration\InitialAccessTokenState;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\PageRequest;
use ClaviaTest\Support\Fake\SeededRandomSource;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;

/**
 * What every {@see InitialAccessTokenRepository} must do, run against the double and PostgreSQL.
 */
trait InitialAccessTokenRepositoryContract
{
    abstract protected function initialAccessTokens(): InitialAccessTokenRepository;

    #[Test]
    public function anIssuedTokenIsReadBackWhole(): void
    {
        $token = $this->anInitialAccessToken('partner', maxUses: 3);
        $this->initialAccessTokens()->add($token);

        $stored = $this->initialAccessTokens()->find($token->id);

        self::assertNotNull($stored);
        self::assertTrue($stored->digest->equals(Digest::of('partner')));
        self::assertSame('For partner', $stored->description);
        self::assertEquals(new DateTimeImmutable('2026-01-15T10:00:00Z'), $stored->createdAt);
        self::assertEquals(new DateTimeImmutable('2026-01-22T10:00:00Z'), $stored->expiresAt);
        self::assertSame(3, $stored->maxUses);
        self::assertSame(0, $stored->uses);
        self::assertNull($stored->revokedAt);
        $unknown = InitialAccessTokenId::generate(new SeededRandomSource(99));
        self::assertNull($this->initialAccessTokens()->find($unknown));
        self::assertTrue($this->initialAccessTokens()->findByDigest(Digest::of('partner'))?->id->equals($token->id));
        self::assertNull($this->initialAccessTokens()->findByDigest(Digest::of('nobody')));
    }

    #[Test]
    public function aUseIsSpentUntilNoneIsLeft(): void
    {
        $token = $this->anInitialAccessToken('partner', maxUses: 2);
        $this->initialAccessTokens()->add($token);
        $now = new DateTimeImmutable('2026-01-16T10:00:00Z');

        $first = $this->initialAccessTokens()->spendOne(Digest::of('partner'), $now);
        $second = $this->initialAccessTokens()->spendOne(Digest::of('partner'), $now);
        $third = $this->initialAccessTokens()->spendOne(Digest::of('partner'), $now);

        self::assertTrue($first?->equals($token->id));
        self::assertTrue($second?->equals($token->id));
        self::assertNull($third, 'Used up.');
        self::assertSame(2, $this->initialAccessTokens()->find($token->id)?->uses);
    }

    #[Test]
    public function anExpiredRevokedOrUnknownTokenSpendsNothing(): void
    {
        $expired = $this->anInitialAccessToken('expired');
        $revoked = $this->anInitialAccessToken('revoked');
        $this->initialAccessTokens()->add($expired);
        $this->initialAccessTokens()->add($revoked);
        $this->initialAccessTokens()->save($revoked->revoke(new DateTimeImmutable('2026-01-15T11:00:00Z')));
        $now = new DateTimeImmutable('2026-01-16T10:00:00Z');

        self::assertNull($this->initialAccessTokens()->spendOne(Digest::of('expired'), $expired->expiresAt));
        self::assertNull($this->initialAccessTokens()->spendOne(Digest::of('revoked'), $now));
        self::assertNull($this->initialAccessTokens()->spendOne(Digest::of('nobody'), $now));
        self::assertSame(0, $this->initialAccessTokens()->find($expired->id)?->uses);
        self::assertSame(0, $this->initialAccessTokens()->find($revoked->id)?->uses);
    }

    #[Test]
    public function savingRecordsARevocationAndNeverTheUses(): void
    {
        $token = $this->anInitialAccessToken('partner', maxUses: 5);
        $this->initialAccessTokens()->add($token);
        $now = new DateTimeImmutable('2026-01-16T10:00:00Z');
        $spent = $this->initialAccessTokens()->spendOne(Digest::of('partner'), $now);
        self::assertNotNull($spent);

        // A copy read before the use was spent: saving it must not give the use back.
        $this->initialAccessTokens()->save($token->revoke(new DateTimeImmutable('2026-01-17T10:00:00Z')));

        $stored = $this->initialAccessTokens()->find($token->id);
        self::assertEquals(new DateTimeImmutable('2026-01-17T10:00:00Z'), $stored?->revokedAt);
        self::assertSame(1, $stored?->uses);
    }

    #[Test]
    public function tokensArePagedNewestFirstAndSearchedByDescription(): void
    {
        $this->initialAccessTokens()->add($this->anInitialAccessToken('older', at: '2026-01-14T10:00:00Z'));
        $this->initialAccessTokens()->add($this->anInitialAccessToken('newer', at: '2026-01-15T10:00:00Z'));

        $now = new DateTimeImmutable('2026-01-16T10:00:00Z');
        $all = $this->initialAccessTokens()->page(PageRequest::of(1, 10, ''), $now);
        $found = $this->initialAccessTokens()->page(PageRequest::of(1, 10, 'OLDER'), $now);

        self::assertSame(2, $all->total);
        self::assertSame(['For newer', 'For older'], array_map(
            static fn (InitialAccessToken $token): string => $token->description,
            $all->items,
        ));
        self::assertSame(1, $found->total);
        self::assertSame('For older', $found->items[0]->description);
    }

    #[Test]
    public function tokensAreFilteredByTheStateTheDomainTellsAtTheInstantGiven(): void
    {
        // Issued 2026-01-15T10:00:00Z, so each expires 2026-01-22T10:00:00Z.
        $now = new DateTimeImmutable('2026-01-20T10:00:00Z');
        $expiry = new DateTimeImmutable('2026-01-22T10:00:00Z');
        $tokens = [
            'active' => $this->anInitialAccessToken('active', maxUses: 2),
            'one-use-left' => $this->anInitialAccessToken('one-use-left', maxUses: 2),
            'used-up' => $this->anInitialAccessToken('used-up', maxUses: 1),
            'revoked' => $this->anInitialAccessToken('revoked', maxUses: 2),
            'revoked-and-used-up' => $this->anInitialAccessToken('revoked-and-used-up', maxUses: 1),
            'revoked-unused' => $this->anInitialAccessToken('revoked-unused', maxUses: 1),
        ];
        foreach ($tokens as $token) {
            $this->initialAccessTokens()->add($token);
        }
        $spend = function (string $secret) use ($now): void {
            self::assertNotNull($this->initialAccessTokens()->spendOne(Digest::of($secret), $now));
        };
        $spend('one-use-left');
        $spend('used-up');
        $spend('revoked-and-used-up');
        $revokedAt = new DateTimeImmutable('2026-01-20T11:00:00Z');
        foreach (['revoked', 'revoked-and-used-up', 'revoked-unused'] as $revoked) {
            $this->initialAccessTokens()->save($tokens[$revoked]->revoke($revokedAt));
        }

        // Each instant: before every expiry, the expiry itself (expired from that instant on, as a token stops
        // registering then), and after it. A revocation before the instant asked about counts all the same.
        foreach ([$now, $expiry->modify('-1 second'), $expiry, $expiry->modify('+1 day')] as $at) {
            $stored = $this->initialAccessTokens()->page(PageRequest::of(1, 50), $at)->items;
            self::assertCount(count($tokens), $stored);
            foreach (InitialAccessTokenState::cases() as $state) {
                $expected = $this->described(array_values(array_filter(
                    $stored,
                    static fn (InitialAccessToken $token): bool => $token->stateAt($at) === $state,
                )));
                $listed = $this->initialAccessTokens()->page(PageRequest::of(1, 50), $at, $state);

                self::assertSame(
                    $expected,
                    $this->described($listed->items),
                    sprintf('%s at %s', $state->value, $at->format('c')),
                );
                self::assertCount($listed->total, $expected);
            }
        }

        // What the domain decides where several states apply: revoked before expired, expired before used up.
        $at = $expiry->modify('+1 day');
        self::assertSame(['For revoked', 'For revoked-and-used-up', 'For revoked-unused'], $this->described(
            $this->initialAccessTokens()->page(PageRequest::of(1, 50), $at, InitialAccessTokenState::Revoked)->items,
        ));
        self::assertSame(['For active', 'For one-use-left', 'For used-up'], $this->described(
            $this->initialAccessTokens()->page(PageRequest::of(1, 50), $at, InitialAccessTokenState::Expired)->items,
        ));
        self::assertSame(['For used-up'], $this->described(
            $this->initialAccessTokens()->page(PageRequest::of(1, 50), $now, InitialAccessTokenState::UsedUp)->items,
        ));
        self::assertSame(['For active', 'For one-use-left'], $this->described(
            $this->initialAccessTokens()->page(PageRequest::of(1, 50), $now, InitialAccessTokenState::Active)->items,
        ));
        self::assertSame([], $this->described(
            $this->initialAccessTokens()->page(PageRequest::of(1, 50), $expiry, InitialAccessTokenState::Active)->items,
        ), 'Expired at its expiry, to the microsecond.');
        $searched = $this->initialAccessTokens()->page(
            PageRequest::of(1, 50, 'unused'),
            $now,
            InitialAccessTokenState::Revoked,
        );
        self::assertSame(['For revoked-unused'], $this->described($searched->items), 'The search still applies.');
    }

    /**
     * @param list<InitialAccessToken> $tokens
     *
     * @return list<string>
     */
    private function described(array $tokens): array
    {
        $descriptions = array_map(static fn (InitialAccessToken $token): string => $token->description, $tokens);
        sort($descriptions);

        return $descriptions;
    }

    /** @param positive-int $maxUses */
    private function anInitialAccessToken(
        string $secret,
        int $maxUses = 1,
        string $at = '2026-01-15T10:00:00Z',
    ): InitialAccessToken {
        return InitialAccessToken::issue(
            InitialAccessTokenId::generate(new SeededRandomSource(crc32($secret))),
            Digest::of($secret),
            'For ' . $secret,
            new DateTimeImmutable($at),
            604_800,
            $maxUses,
        );
    }
}
