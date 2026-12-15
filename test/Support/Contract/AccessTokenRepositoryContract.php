<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Domain\Authentication\AuthenticationContext;
use Clavia\Domain\Authentication\AuthenticationMethod;
use Clavia\Domain\OAuth2\AccessToken;
use Clavia\Domain\OAuth2\AccessTokenId;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\OAuth2\AuthorizationCode;
use Clavia\Domain\OAuth2\RefreshTokenId;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\ScopeSet;
use ClaviaTest\Support\Fake\SeededRandomSource;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;

/**
 * What every {@see AccessTokenRepository} must do.
 */
trait AccessTokenRepositoryContract
{
    abstract protected function tokens(): AccessTokenRepository;

    /**
     * An authorization code that exists in the storage under test, for tokens to come from.
     *
     * @param non-empty-string $value Distinct values give distinct codes.
     */
    abstract protected function aStoredCode(string $value): AuthorizationCode;

    /** An API, under this identifier, whose tokens are JWTs: what a revocation reads for rows kept without a `kid`. */
    abstract protected function anApiTakingJwts(Audience $identifier): void;

    #[Test]
    public function anAddedTokenIsReadBackWholeByItsDigest(): void
    {
        $code = $this->aStoredCode('code-1');
        $this->tokens()->add($this->aToken('token-1', $code));

        $stored = $this->tokens()->findByDigest(Digest::of('token-1'));

        self::assertNotNull($stored);
        self::assertTrue($stored->digest->equals(Digest::of('token-1')));
        self::assertTrue($stored->clientId->equals($code->clientId));
        self::assertTrue($stored->userId?->equals($code->userId));
        self::assertTrue($stored->authorizationCodeId?->equals($code->id));
        self::assertSame('openid', $stored->scope->toString());
        self::assertNull($stored->audience);
        self::assertEquals(new DateTimeImmutable('2026-01-15T10:00:10Z'), $stored->issuedAt);
        self::assertEquals(new DateTimeImmutable('2026-01-15T11:00:10Z'), $stored->expiresAt);
        self::assertFalse($stored->isRevoked());
    }

    #[Test]
    public function howThePersonSignedInIsKeptWithoutTheirSession(): void
    {
        // RFC 9470 §6: what a token reports as `acr` and `auth_time` must survive storage.
        $code = $this->aStoredCode('code-1');
        $this->tokens()->add(AccessToken::issueForUser(
            AccessTokenId::generate(new SeededRandomSource(3)),
            Digest::of('token-1'),
            $code->clientId,
            $code->userId,
            null,
            ScopeSet::fromString('openid'),
            new DateTimeImmutable('2026-01-15T10:00:10Z'),
            3600,
            AuthenticationContext::reconstitute(
                new DateTimeImmutable('2026-01-15T09:59:00Z'),
                [
                    AuthenticationMethod::Password,
                    AuthenticationMethod::SoftwareKey,
                    AuthenticationMethod::MultipleFactors,
                ],
                'a-session-id',
            ),
        ));

        $stored = $this->tokens()->findByDigest(Digest::of('token-1'))?->authentication;

        self::assertNotNull($stored);
        self::assertEquals(new DateTimeImmutable('2026-01-15T09:59:00Z'), $stored->authenticatedAt);
        self::assertSame(['pwd', 'swk', 'mfa'], $stored->methodValues());
        self::assertSame('phr', $stored->acr());
        // The session may end long before the token does: a token never names it.
        self::assertNull($stored->sid);
    }

    #[Test]
    public function aTokenAClientObtainedAsItselfIsReadBackWithItsAudienceAndNoSubject(): void
    {
        $code = $this->aStoredCode('code-1');
        $this->tokens()->add(AccessToken::issueToClient(
            AccessTokenId::generate(new SeededRandomSource(9)),
            Digest::of('machine-token'),
            $code->clientId,
            Audience::fromString('https://invoices.example/api/'),
            ScopeSet::fromString('invoices:read'),
            new DateTimeImmutable('2026-01-15T10:00:00Z'),
            600,
        ));

        $stored = $this->tokens()->findByDigest(Digest::of('machine-token'));

        self::assertNotNull($stored);
        self::assertNull($stored->userId);
        self::assertNull($stored->authorizationCodeId);
        self::assertSame('https://invoices.example/api/', $stored->audience?->value);
        self::assertSame('invoices:read', $stored->scope->toString());
        self::assertEquals(new DateTimeImmutable('2026-01-15T10:10:00Z'), $stored->expiresAt);
    }

    #[Test]
    public function anUnknownDigestIsNull(): void
    {
        $this->tokens()->add($this->aToken('token-1', $this->aStoredCode('code-1')));

        self::assertNull($this->tokens()->findByDigest(Digest::of('token-2')));
    }

    #[Test]
    public function revokingByCodeRevokesItsTokensAndOnlyThose(): void
    {
        $leaked = $this->aStoredCode('code-1');
        $other = $this->aStoredCode('code-2');
        $this->tokens()->add($this->aToken('token-1', $leaked));
        $this->tokens()->add($this->aToken('token-2', $other));
        $now = new DateTimeImmutable('2026-01-15T10:05:00Z');

        $revoked = $this->tokens()->revokeIssuedFrom($leaked->id, $now);

        self::assertSame(1, $revoked);
        self::assertEquals($now, $this->tokens()->findByDigest(Digest::of('token-1'))?->revokedAt());
        self::assertFalse($this->tokens()->findByDigest(Digest::of('token-2'))?->isRevoked());
    }

    #[Test]
    public function revokingTwiceKeepsTheFirstInstant(): void
    {
        $code = $this->aStoredCode('code-1');
        $this->tokens()->add($this->aToken('token-1', $code));
        $first = new DateTimeImmutable('2026-01-15T10:05:00Z');

        $this->tokens()->revokeIssuedFrom($code->id, $first);
        $again = $this->tokens()->revokeIssuedFrom($code->id, new DateTimeImmutable('2026-01-15T10:06:00Z'));

        self::assertSame(0, $again);
        self::assertEquals($first, $this->tokens()->findByDigest(Digest::of('token-1'))?->revokedAt());
    }

    #[Test]
    public function oneTokenIsRevokedAloneAndOnce(): void
    {
        $code = $this->aStoredCode('code-1');
        $target = $this->aToken('token-1', $code);
        $this->tokens()->add($target);
        $this->tokens()->add($this->aToken('token-2', $code));
        $first = new DateTimeImmutable('2026-01-15T10:05:00Z');

        self::assertSame(1, $this->tokens()->revoke($target->id, $first));
        self::assertSame(0, $this->tokens()->revoke($target->id, new DateTimeImmutable('2026-01-15T10:06:00Z')));

        self::assertEquals($first, $this->tokens()->findByDigest(Digest::of('token-1'))?->revokedAt());
        self::assertFalse($this->tokens()->findByDigest(Digest::of('token-2'))?->isRevoked());
    }

    #[Test]
    public function revokingARefreshFamilyRevokesTheTokensThatCameWithOrFromIt(): void
    {
        $code = $this->aStoredCode('code-1');
        $family = RefreshTokenId::generate(new SeededRandomSource(41));
        $now = new DateTimeImmutable('2026-01-15T10:05:00Z');
        $this->tokens()->add(AccessToken::issueFromCode(
            AccessTokenId::generate(new SeededRandomSource(42)),
            Digest::of('with-the-family'),
            $code,
            ScopeSet::fromString('openid'),
            new DateTimeImmutable('2026-01-15T10:00:10Z'),
            3600,
            $family,
        ));
        $this->tokens()->add($this->aToken('without-a-family', $code));

        self::assertSame(
            $family->value,
            $this->tokens()->findByDigest(Digest::of('with-the-family'))?->refreshFamilyId?->value,
        );
        self::assertSame(1, $this->tokens()->revokeFamily($family, $now));
        self::assertEquals($now, $this->tokens()->findByDigest(Digest::of('with-the-family'))?->revokedAt());
        self::assertFalse($this->tokens()->findByDigest(Digest::of('without-a-family'))?->isRevoked());
        self::assertSame(0, $this->tokens()->revokeFamily($family, $now));
    }

    #[Test]
    public function revokingWhatAClientHoldsOnAnApiAsItselfLeavesEverythingElse(): void
    {
        $code = $this->aStoredCode('code-1');
        $client = $code->clientId;
        $invoices = Audience::fromString('https://invoices.example/api/');
        $machine = static fn (string $value, Audience $audience, string $issuedAt): AccessToken =>
            AccessToken::issueToClient(
                AccessTokenId::generate(new SeededRandomSource(crc32($value))),
                Digest::of($value),
                $client,
                $audience,
                ScopeSet::fromString('invoices:read'),
                new DateTimeImmutable($issuedAt),
                600,
            );
        $this->tokens()->add($machine('live', $invoices, '2026-01-15T10:00:00Z'));
        $this->tokens()->add($machine('expired', $invoices, '2026-01-15T09:00:00Z'));
        $this->tokens()->add(
            $machine('elsewhere', Audience::fromString('https://reports.example/api/'), '2026-01-15T10:00:00Z'),
        );
        $this->tokens()->add($this->aToken('a-person', $code));

        $now = new DateTimeImmutable('2026-01-15T10:05:00Z');
        $revoked = $this->tokens()->revokeIssuedToClient($client, $invoices, $now);

        self::assertSame(1, $revoked);
        self::assertTrue($this->tokens()->findByDigest(Digest::of('live'))?->isRevoked());
        self::assertFalse($this->tokens()->findByDigest(Digest::of('expired'))?->isRevoked());
        self::assertFalse($this->tokens()->findByDigest(Digest::of('elsewhere'))?->isRevoked());
        self::assertFalse($this->tokens()->findByDigest(Digest::of('a-person'))?->isRevoked());
        self::assertSame(0, $this->tokens()->revokeIssuedToClient($client, $invoices, $now), 'Once.');
    }

    #[Test]
    public function revokingWhatASigningKeySignedRevokesItsLiveJwtsAndNothingElse(): void
    {
        $code = $this->aStoredCode('code-1');
        $signedBy = fn (string $value, string $kid, string $issuedAt): AccessToken
            => AccessToken::issueToClient(
                AccessTokenId::generate(new SeededRandomSource(crc32($value))),
                Digest::of('opaque-' . $value),
                $code->clientId,
                Audience::fromString('https://invoices.example/api/'),
                ScopeSet::fromString('invoices:read'),
                new DateTimeImmutable($issuedAt),
                600,
            )->presentedAs(Digest::of($value), $kid);
        $this->tokens()->add($signedBy('by-the-key', 'kid-revoked', '2026-01-15T10:00:00Z'));
        $this->tokens()->add($signedBy('expired', 'kid-revoked', '2026-01-15T09:00:00Z'));
        $this->tokens()->add($signedBy('by-another-key', 'kid-kept', '2026-01-15T10:00:00Z'));
        $this->tokens()->add($this->aToken('opaque', $code));

        $now = new DateTimeImmutable('2026-01-15T10:05:00Z');
        $revoked = $this->tokens()->revokeSignedBy(
            'kid-revoked',
            new DateTimeImmutable('2026-01-15T08:00:00Z'),
            $now,
            $now,
        );

        self::assertSame(1, $revoked);
        self::assertSame('kid-revoked', $this->tokens()->findByDigest(Digest::of('by-the-key'))?->signingKid);
        self::assertTrue($this->tokens()->findByDigest(Digest::of('by-the-key'))?->isRevoked());
        self::assertFalse($this->tokens()->findByDigest(Digest::of('expired'))?->isRevoked());
        self::assertFalse($this->tokens()->findByDigest(Digest::of('by-another-key'))?->isRevoked());
        self::assertFalse($this->tokens()->findByDigest(Digest::of('opaque'))?->isRevoked(), 'Nothing signed it.');
        self::assertNull($this->tokens()->findByDigest(Digest::of('opaque'))?->signingKid);
    }

    #[Test]
    public function countingWhatASigningKeySignedForetellsItsRevocationExactly(): void
    {
        // docs/design/signing-key-rotation.md §5.2: the dry run counts what the revocation revokes, by the same
        // rule, each token in one part; then the revocation revokes exactly those, and nothing is left to count.
        $code = $this->aStoredCode('code-1');
        $jwts = Audience::fromString('https://reports.example/api/');
        $opaque = Audience::fromString('https://invoices.example/api/');
        $this->anApiTakingJwts($jwts);
        /** @param positive-int $lifetime */
        $minted = fn (
            string $value,
            Audience $audience,
            string $issuedAt,
            ?string $kid,
            int $lifetime = 7200,
        ): AccessToken => AccessToken::issueToClient(
            AccessTokenId::generate(new SeededRandomSource(crc32($value))),
            Digest::of('opaque-' . $value),
            $code->clientId,
            $audience,
            ScopeSet::fromString('reports:read'),
            new DateTimeImmutable($issuedAt),
            $lifetime,
        )->presentedAs(Digest::of($value), $kid);
        $now = new DateTimeImmutable('2026-01-15T10:05:00Z');
        $activeFrom = new DateTimeImmutable('2026-01-15T09:00:00Z');
        $activeUntil = new DateTimeImmutable('2026-01-15T10:00:00Z');
        $counted = [
            // Recorded with the key's kid: exact, whichever API.
            'by-the-key' => [$minted('by-the-key', $jwts, '2026-01-15T10:00:00Z', 'kid-revoked'), 'exact'],
            'by-the-key-for-another-api' => [
                $minted('by-the-key-for-another-api', $opaque, '2026-01-15T09:30:00Z', 'kid-revoked'),
                'exact',
            ],
            // Recorded with no kid, for an API taking JWTs, within the window, its ends included: estimated.
            'older' => [$minted('older', $jwts, '2026-01-15T09:30:00Z', null), 'estimated'],
            'older-at-the-start' => [$minted('older-at-the-start', $jwts, '2026-01-15T09:00:00Z', null), 'estimated'],
            'older-at-the-end' => [$minted('older-at-the-end', $jwts, '2026-01-15T10:00:00Z', null), 'estimated'],
        ];
        $left = [
            'expired' => $minted('expired', $jwts, '2026-01-15T09:30:00Z', 'kid-revoked', 2100),
            'revoked' => $minted('revoked', $jwts, '2026-01-15T09:30:00Z', 'kid-revoked'),
            'by-another-key' => $minted('by-another-key', $jwts, '2026-01-15T09:30:00Z', 'kid-kept'),
            'older-before' => $minted('older-before', $jwts, '2026-01-15T08:59:59Z', null),
            'older-after' => $minted('older-after', $jwts, '2026-01-15T10:00:01Z', null),
            'older-for-an-opaque-api' => $minted('older-for-an-opaque-api', $opaque, '2026-01-15T09:30:00Z', null),
            'older-expired' => $minted('older-expired', $jwts, '2026-01-15T09:00:00Z', null, 3900),
        ];
        foreach ([...array_column($counted, 0), ...array_values($left)] as $token) {
            $this->tokens()->add($token);
        }
        $this->tokens()->add($this->aToken('a-person', $code));
        $revokedAt = new DateTimeImmutable('2026-01-15T10:01:00Z');
        self::assertSame(1, $this->tokens()->revoke($left['revoked']->id, $revokedAt));

        $count = $this->tokens()->countSignedBy('kid-revoked', $activeFrom, $activeUntil, $now);

        self::assertSame(2, $count->exact);
        self::assertSame(3, $count->estimated);
        self::assertSame(
            $count->exact + $count->estimated,
            $this->tokens()->revokeSignedBy('kid-revoked', $activeFrom, $activeUntil, $now),
            'The revocation revokes what the count counted.',
        );
        foreach (array_keys($counted) as $value) {
            self::assertTrue($this->tokens()->findByDigest(Digest::of($value))?->isRevoked(), $value);
        }
        foreach (['expired', 'by-another-key', 'older-before', 'older-after', 'older-for-an-opaque-api'] as $value) {
            self::assertFalse($this->tokens()->findByDigest(Digest::of($value))?->isRevoked(), $value);
        }
        $after = $this->tokens()->countSignedBy('kid-revoked', $activeFrom, $activeUntil, $now);
        self::assertSame([0, 0], [$after->exact, $after->estimated], 'Nothing left to revoke.');
    }

    #[Test]
    public function revokingACodeThatMintedNothingRevokesNothing(): void
    {
        $code = $this->aStoredCode('code-1');

        $revoked = $this->tokens()->revokeIssuedFrom($code->id, new DateTimeImmutable('2026-01-15T10:05:00Z'));

        self::assertSame(0, $revoked);
    }

    private function aToken(string $value, AuthorizationCode $code): AccessToken
    {
        return AccessToken::issueFromCode(
            AccessTokenId::generate(new SeededRandomSource(crc32($value))),
            Digest::of($value),
            $code,
            ScopeSet::fromString('openid'),
            new DateTimeImmutable('2026-01-15T10:00:10Z'),
            3600,
        );
    }
}
