<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Tenancy;

use Clavia\Domain\Shared\SecretGenerator;
use DateTimeImmutable;

/**
 * A host of a tenant's own, where its sign-in pages and endpoints are served once DNS proves the tenant
 * controls it (docs/design/multi-tenancy-organisations.md §2, *Custom domains*, §5.4).
 *
 * The proof is a `TXT` record, `_clavia-challenge.<domain>`, holding the challenge Clavia gave: whoever
 * controls the zone controls the name. It is looked for when the operators ask, then every day; a record
 * missing for {@see self::LAPSE_AFTER_DAYS} days switches the domain off, so a name that changed hands
 * stops serving a tenant it no longer belongs to. A domain is a tenant's alone: a name may be added by
 * several, but only one at a time has it verified (the storage's arbiter), so nobody holds a name by
 * adding it first.
 *
 * Each host is an issuer of its own (§10, question 1, settled on #518): tokens minted on the domain name
 * it as their issuer, beside the tenant's derived host, which keeps serving, so relying parties move one by
 * one.
 */
final readonly class CustomDomain
{
    /** How long a verified domain's record may be missing before the domain is switched off, days. */
    public const int LAPSE_AFTER_DAYS = 7;

    /** The label the challenge is published under, before the domain. */
    public const string RECORD_LABEL = '_clavia-challenge';

    /** What the challenge's value starts with, so that a zone's reader knows whose it is. */
    public const string CHALLENGE_PREFIX = 'clavia-domain-verification=';

    /** Random letters and digits after the prefix: 190 bits. */
    private const int CHALLENGE_LENGTH = 32;

    /** @param non-empty-string $challenge */
    private function __construct(
        public CustomDomainId $id,
        public CustomDomainName $name,
        public string $challenge,
        public DateTimeImmutable $createdAt,
        public ?DateTimeImmutable $verifiedAt,
        public ?DateTimeImmutable $failingSince,
        public ?DateTimeImmutable $lapsedAt,
    ) {
    }

    /** A domain just added: pending, with a fresh challenge. */
    public static function add(
        CustomDomainId $id,
        CustomDomainName $name,
        SecretGenerator $secrets,
        DateTimeImmutable $now,
    ): self {
        return new self(
            $id,
            $name,
            self::CHALLENGE_PREFIX . $secrets->alphanumeric(self::CHALLENGE_LENGTH),
            $now,
            null,
            null,
            null,
        );
    }

    /** @param non-empty-string $challenge */
    public static function reconstitute(
        CustomDomainId $id,
        CustomDomainName $name,
        string $challenge,
        DateTimeImmutable $createdAt,
        ?DateTimeImmutable $verifiedAt,
        ?DateTimeImmutable $failingSince,
        ?DateTimeImmutable $lapsedAt,
    ): self {
        return new self($id, $name, $challenge, $createdAt, $verifiedAt, $failingSince, $lapsedAt);
    }

    public function status(): CustomDomainStatus
    {
        return match (true) {
            $this->lapsedAt !== null => CustomDomainStatus::Lapsed,
            $this->verifiedAt !== null => CustomDomainStatus::Verified,
            default => CustomDomainStatus::Pending,
        };
    }

    /** Whether the domain serves its tenant now. */
    public function serves(): bool
    {
        return $this->status() === CustomDomainStatus::Verified;
    }

    /**
     * The name the `TXT` record is published under.
     *
     * @return non-empty-string
     */
    public function recordName(): string
    {
        return self::RECORD_LABEL . '.' . $this->name->value;
    }

    /**
     * Whether one of the records found under {@see recordName()} is the challenge, compared in constant
     * time: a zone may hold other values there, another tenant's included.
     *
     * @param list<string> $records
     */
    public function isProvenBy(array $records): bool
    {
        $proven = false;
        foreach ($records as $record) {
            $proven = hash_equals($this->challenge, $record) || $proven;
        }

        return $proven;
    }

    /** The domain once its record was found when its operators asked: verified, whatever it was. */
    public function verified(DateTimeImmutable $now): self
    {
        return new self($this->id, $this->name, $this->challenge, $this->createdAt, $now, null, null);
    }

    /**
     * The domain after the daily look for its record: a verified domain whose record is there is no
     * longer failing; one whose record is not starts failing, and lapses once it has failed for
     * {@see self::LAPSE_AFTER_DAYS} days. A domain that is not verified is unchanged: only its
     * operators' asking verifies it.
     */
    public function checked(bool $proven, DateTimeImmutable $now): self
    {
        if (! $this->serves()) {
            return $this;
        }
        if ($proven) {
            return $this->failingSince === null ? $this : clone($this, ['failingSince' => null]);
        }
        $since = $this->failingSince ?? $now;
        $lapses = $now >= $since->modify('+' . self::LAPSE_AFTER_DAYS . ' days');

        return clone($this, ['failingSince' => $since, 'lapsedAt' => $lapses ? $now : null]);
    }
}
