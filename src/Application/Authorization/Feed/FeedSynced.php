<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authorization\Feed;

/**
 * What a run of the identity feed did: entries sent, entries the engine could not take (retried
 * later), and what is left waiting.
 */
final readonly class FeedSynced
{
    /**
     * @param non-negative-int $sent
     * @param non-negative-int $failed
     * @param non-negative-int $pending
     * @param bool $available Whether fine-grained authorization is on: off, nothing was sent.
     */
    public function __construct(
        public int $sent,
        public int $failed,
        public int $pending,
        public bool $available,
    ) {
    }

    /**
     * Nothing done: what a run across the tenants adds up from (docs/design/multi-tenancy.md §5.2). Unavailable
     * until a tenant's part says otherwise: the engine is the instance's, so every part says the same.
     */
    public static function none(): self
    {
        return new self(0, 0, 0, false);
    }

    /** This run and another tenant's, together. */
    public function plus(self $other): self
    {
        return new self(
            $this->sent + $other->sent,
            $this->failed + $other->failed,
            $this->pending + $other->pending,
            $this->available || $other->available,
        );
    }
}
