<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Oidc;

use Clavia\Domain\Shared\InvalidValue;
use DateTimeImmutable;
use LogicException;

/**
 * A key this server signs tokens with, described by its public half and its place in
 * the rotation.
 *
 * The private half is not here, and never is: only the signing backend holds it. This
 * object answers the questions everything else asks — which key signs, which keys a
 * relying party must still be able to verify with — and enforces the one rule of the
 * lifecycle: a key that stops signing stays published until every token it could have
 * signed has expired.
 */
final class SigningKey
{
    private function __construct(
        public readonly PublicJwk $publicJwk,
        private SigningKeyStatus $status,
        public readonly DateTimeImmutable $createdAt,
        private ?DateTimeImmutable $activatedAt,
        private ?DateTimeImmutable $retiredAt,
        private ?DateTimeImmutable $publishedUntil,
        private ?DateTimeImmutable $revokedAt = null,
    ) {
    }

    /** A key that has just been created and signs from now on. */
    public static function activate(PublicJwk $publicJwk, DateTimeImmutable $now): self
    {
        return new self($publicJwk, SigningKeyStatus::Active, $now, $now, null, null);
    }

    /**
     * A key that has just been created to sign later: published from now on, so that relying parties
     * that pin keys can add it before a rotation promotes it ({@see promote()}).
     */
    public static function prepare(PublicJwk $publicJwk, DateTimeImmutable $now): self
    {
        return new self($publicJwk, SigningKeyStatus::Next, $now, null, null, null);
    }

    /**
     * Rebuild a key from storage.
     *
     * @throws InvalidValue When the dates contradict the status: a next key has none, an active one
     *                      its activation only, a retired one an activation, a retirement and a
     *                      publication end; a revoked one its revocation, which ended its publication.
     */
    public static function reconstitute(
        PublicJwk $publicJwk,
        SigningKeyStatus $status,
        DateTimeImmutable $createdAt,
        ?DateTimeImmutable $activatedAt,
        ?DateTimeImmutable $retiredAt,
        ?DateTimeImmutable $publishedUntil,
        ?DateTimeImmutable $revokedAt = null,
    ): self {
        $consistent = match ($status) {
            SigningKeyStatus::Next => $activatedAt === null && $retiredAt === null && $publishedUntil === null
                && $revokedAt === null,
            SigningKeyStatus::Active => $activatedAt !== null && $retiredAt === null && $publishedUntil === null
                && $revokedAt === null,
            SigningKeyStatus::Retired => $activatedAt !== null && $retiredAt !== null && $publishedUntil !== null
                && $revokedAt === null,
            SigningKeyStatus::Revoked => $revokedAt !== null
                && $publishedUntil?->format('U.u') === $revokedAt->format('U.u'),
        };
        if (! $consistent) {
            throw new InvalidValue('A next signing key has no dates but its creation; an active one has been '
                . 'activated; a retired one has been activated, retired, and has a publication end; a revoked one '
                . 'has been revoked, which ended its publication.');
        }

        return new self($publicJwk, $status, $createdAt, $activatedAt, $retiredAt, $publishedUntil, $revokedAt);
    }

    /** @return non-empty-string */
    public function kid(): string
    {
        return $this->publicJwk->kid;
    }

    public function algorithm(): SigningAlgorithm
    {
        return $this->publicJwk->algorithm;
    }

    public function status(): SigningKeyStatus
    {
        return $this->status;
    }

    public function isActive(): bool
    {
        return $this->status === SigningKeyStatus::Active;
    }

    public function isNext(): bool
    {
        return $this->status === SigningKeyStatus::Next;
    }

    /** When it started signing; null while it is next. */
    public function activatedAt(): ?DateTimeImmutable
    {
        return $this->activatedAt;
    }

    /**
     * Make the next key the one that signs, from `$now`. The rotation that promotes it retires the
     * active key in the same transaction: at most one key is ever active.
     *
     * @throws LogicException When the key is not the next key: only it can be promoted.
     */
    public function promote(DateTimeImmutable $now): void
    {
        if (! $this->isNext()) {
            throw new LogicException(
                sprintf('Signing key %s is %s: only the next key is promoted.', $this->kid(), $this->status->value),
            );
        }

        $this->status = SigningKeyStatus::Active;
        $this->activatedAt = $now;
    }

    public function retiredAt(): ?DateTimeImmutable
    {
        return $this->retiredAt;
    }

    /** When the key leaves the JWKS: its grace's end once retired, its revocation once revoked; null before. */
    public function publishedUntil(): ?DateTimeImmutable
    {
        return $this->publishedUntil;
    }

    /**
     * Stop signing with this key, and keep publishing it for `$graceSeconds`.
     *
     * The grace must outlast every token the key could have signed in its last moments
     * as the active key, plus however long a relying party may cache the JWKS; withdraw
     * it sooner and tokens still within their lifetime stop verifying.
     *
     * Retiring a retired key changes nothing: its publication window was fixed when it
     * stopped signing, and is not reopened.
     *
     * @param positive-int $graceSeconds
     */
    public function retire(DateTimeImmutable $now, int $graceSeconds): void
    {
        $until = $this->publishedUntilIfRetiredAt($now, $graceSeconds);
        if ($until === null) {
            return;
        }

        $this->status = SigningKeyStatus::Retired;
        $this->retiredAt = $now;
        $this->publishedUntil = $until;
    }

    /**
     * When the key would leave the JWKS were it retired at `$now` with `$graceSeconds` of grace: what
     * {@see self::retire()} would fix, told ahead of a rotation. Null unless the key is active, the only one a
     * rotation retires: the next key is promoted, and a retired key's window is fixed already.
     *
     * @param positive-int $graceSeconds
     */
    public function publishedUntilIfRetiredAt(DateTimeImmutable $now, int $graceSeconds): ?DateTimeImmutable
    {
        return $this->isActive() ? $now->modify(sprintf('+%d seconds', $graceSeconds)) : null;
    }

    /**
     * When the key signed tokens, as a revocation reads it to find the ones recorded before their `kid` was kept
     * (docs/design/signing-key-rotation.md §5.2): from its activation to its retirement, to its revocation when it
     * was revoked while active, or to `$now` while it is active. Null for a key that never signed: the next key, or
     * one revoked while next.
     *
     * @return array{DateTimeImmutable, DateTimeImmutable}|null From, then until, both included.
     */
    public function signingWindow(DateTimeImmutable $now): ?array
    {
        if ($this->activatedAt === null) {
            return null;
        }

        return [$this->activatedAt, $this->retiredAt ?? $this->revokedAt ?? $now];
    }

    public function isRevoked(): bool
    {
        return $this->status === SigningKeyStatus::Revoked;
    }

    /** When it was withdrawn; null unless it is revoked. */
    public function revokedAt(): ?DateTimeImmutable
    {
        return $this->revokedAt;
    }

    /**
     * Withdraw the key at `$now`, for one that may be compromised: it leaves the JWKS at once, rather
     * than at the end of its grace, and is never published nor promoted again
     * (docs/design/signing-key-rotation.md §5.2, §5.3). Whatever it was keeps its dates: a revoked key
     * that was retired still says when it stopped signing.
     *
     * Revoking the active or the next key alone would leave nothing to sign with, or a key the same
     * compromise exposed: that is a use case's to refuse, which does it within *rotate and revoke* only.
     * Revoking a revoked key changes nothing: the first instant stands.
     */
    public function revoke(DateTimeImmutable $now): void
    {
        if ($this->isRevoked()) {
            return;
        }

        $this->status = SigningKeyStatus::Revoked;
        $this->revokedAt = $now;
        $this->publishedUntil = $now;
    }

    /**
     * Whether a relying party must find this key in the JWKS: from the moment it is made, next or
     * active, and until its publication window closes once it is retired. Never once it is revoked.
     */
    public function isPublishedAt(DateTimeImmutable $now): bool
    {
        if ($this->isRevoked()) {
            return false;
        }

        return $this->publishedUntil === null || $now < $this->publishedUntil;
    }
}
