<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Identity;

use Clavia\Domain\Shared\InvalidValue;
use DateTimeImmutable;

/**
 * Which accounts to list, beside the page's search: every condition given must hold; none given lists them all.
 *
 * The period is read as the audit trail's is ({@see \Clavia\Domain\Audit\AuditQuery}): from its start, included,
 * up to its end, excluded, so consecutive periods count each account once.
 */
final readonly class UserQuery
{
    /**
     * @param DateTimeImmutable|null $createdSince Accounts created from this instant, included.
     * @param DateTimeImmutable|null $createdUntil Accounts created before this instant.
     * @param list<UserId>|null      $ids          Only the accounts among these (`ids=`), naming the people a
     *                                             list of ids points at, such as a relationship's subjects, in
     *                                             one request; an id naming no account is left out.
     *
     * @throws InvalidValue When the period ends before it starts.
     */
    public function __construct(
        public ?DateTimeImmutable $createdSince = null,
        public ?DateTimeImmutable $createdUntil = null,
        public ?array $ids = null,
    ) {
        if ($createdSince !== null && $createdUntil !== null && $createdUntil <= $createdSince) {
            throw new InvalidValue('The period accounts were created in ends after it starts.');
        }
    }

    /** Whether the account is one the query lists, the search aside. */
    public function matches(User $user): bool
    {
        return ($this->ids === null || array_any($this->ids, static fn (UserId $id): bool => $id->equals($user->id)))
            && ($this->createdSince === null || $user->createdAt >= $this->createdSince)
            && ($this->createdUntil === null || $user->createdAt < $this->createdUntil);
    }
}
