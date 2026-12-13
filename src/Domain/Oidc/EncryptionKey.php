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
 * A key clients encrypt request objects to (RFC 9101 §6.1; docs/design/encrypted-request-objects.md), described by
 * its public half and its place in the rotation. The private half is not here, and never is: only the backend holds
 * it, and decrypts with it.
 *
 * It answers what the JWKS and the decrypter ask: which keys are published (the active and the next one, never a
 * retired one, which would invite new objects to a key on its way out), and which still decrypt (those, and a
 * retired key until its grace ends, for an object a client encrypted to the JWKS it had cached).
 */
final class EncryptionKey
{
    private function __construct(
        public readonly EncryptionJwk $publicJwk,
        private EncryptionKeyStatus $status,
        public readonly DateTimeImmutable $createdAt,
        private ?DateTimeImmutable $activatedAt,
        private ?DateTimeImmutable $retiredAt,
        private ?DateTimeImmutable $decryptsUntil,
    ) {
    }

    /** A key that has just been created and that clients encrypt to from now on. */
    public static function activate(EncryptionJwk $publicJwk, DateTimeImmutable $now): self
    {
        return new self($publicJwk, EncryptionKeyStatus::Active, $now, $now, null, null);
    }

    /** A key made to take over later, published from now on so clients can encrypt to it ahead of a rotation. */
    public static function prepare(EncryptionJwk $publicJwk, DateTimeImmutable $now): self
    {
        return new self($publicJwk, EncryptionKeyStatus::Next, $now, null, null, null);
    }

    /**
     * Rebuild a key from storage.
     *
     * @throws InvalidValue When the dates contradict the status: a next key has none, an active one its activation
     *                      only, a retired one an activation, a retirement and the end of its grace.
     */
    public static function reconstitute(
        EncryptionJwk $publicJwk,
        EncryptionKeyStatus $status,
        DateTimeImmutable $createdAt,
        ?DateTimeImmutable $activatedAt,
        ?DateTimeImmutable $retiredAt,
        ?DateTimeImmutable $decryptsUntil,
    ): self {
        $consistent = match ($status) {
            EncryptionKeyStatus::Next => $activatedAt === null && $retiredAt === null && $decryptsUntil === null,
            EncryptionKeyStatus::Active => $activatedAt !== null && $retiredAt === null && $decryptsUntil === null,
            EncryptionKeyStatus::Retired => $activatedAt !== null && $retiredAt !== null && $decryptsUntil !== null,
        };
        if (! $consistent) {
            throw new InvalidValue('A next encryption key has no dates but its creation; an active one has been '
                . 'activated; a retired one has been activated, retired, and decrypts until its grace ends.');
        }

        return new self($publicJwk, $status, $createdAt, $activatedAt, $retiredAt, $decryptsUntil);
    }

    /** @return non-empty-string */
    public function kid(): string
    {
        return $this->publicJwk->kid;
    }

    public function status(): EncryptionKeyStatus
    {
        return $this->status;
    }

    public function isActive(): bool
    {
        return $this->status === EncryptionKeyStatus::Active;
    }

    public function isNext(): bool
    {
        return $this->status === EncryptionKeyStatus::Next;
    }

    public function activatedAt(): ?DateTimeImmutable
    {
        return $this->activatedAt;
    }

    public function retiredAt(): ?DateTimeImmutable
    {
        return $this->retiredAt;
    }

    /** When a retired key stops decrypting; null before it is retired. */
    public function decryptsUntil(): ?DateTimeImmutable
    {
        return $this->decryptsUntil;
    }

    /**
     * Make the next key the active one, from `$now`. The rotation that promotes it retires the active key in the
     * same transaction: at most one key is ever active.
     *
     * @throws LogicException When the key is not the next key.
     */
    public function promote(DateTimeImmutable $now): void
    {
        if (! $this->isNext()) {
            throw new LogicException(
                sprintf('Encryption key %s is %s: only the next key is promoted.', $this->kid(), $this->status->value),
            );
        }
        $this->status = EncryptionKeyStatus::Active;
        $this->activatedAt = $now;
    }

    /**
     * Stop publishing this key, and keep it decrypting for `$graceSeconds`: past any client's cached JWKS, and past a
     * request held behind a sign-in. Retiring a retired key changes nothing: its grace was fixed when it was retired.
     *
     * @param positive-int $graceSeconds
     */
    public function retire(DateTimeImmutable $now, int $graceSeconds): void
    {
        if (! $this->isActive()) {
            return;
        }
        $this->status = EncryptionKeyStatus::Retired;
        $this->retiredAt = $now;
        $this->decryptsUntil = $now->modify(sprintf('+%d seconds', $graceSeconds));
    }

    /** Whether clients find it in the JWKS: the active and the next key, never a retired one. */
    public function isPublished(): bool
    {
        return $this->status !== EncryptionKeyStatus::Retired;
    }

    /** Whether what was encrypted to it is still read at `$now`: published, or retired within its grace. */
    public function decryptsAt(DateTimeImmutable $now): bool
    {
        return $this->decryptsUntil === null || $now < $this->decryptsUntil;
    }
}
