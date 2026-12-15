<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Clients\Registration;

/**
 * What a purge deleted, pass by pass ({@see PurgeUnusedRegistrations}).
 */
final readonly class PurgedRegistrations
{
    /**
     * @param non-negative-int $unused     Clients an initial access token let in, never used.
     * @param non-negative-int $openUnused Clients nobody vetted, never used.
     * @param non-negative-int $openIdle   Clients nobody vetted, not used for too long.
     */
    public function __construct(
        public int $unused,
        public int $openUnused,
        public int $openIdle,
    ) {
    }

    /** @return non-negative-int */
    public function total(): int
    {
        return $this->unused + $this->openUnused + $this->openIdle;
    }

    /** Nothing purged: what a run across the tenants adds up from (docs/design/multi-tenancy.md §5.2). */
    public static function none(): self
    {
        return new self(0, 0, 0);
    }

    /** This purge and another tenant's, together. */
    public function plus(self $other): self
    {
        return new self(
            $this->unused + $other->unused,
            $this->openUnused + $other->openUnused,
            $this->openIdle + $other->openIdle,
        );
    }
}
