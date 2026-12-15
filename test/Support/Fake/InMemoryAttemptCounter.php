<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Application\Port\AttemptCounter;
use Clavia\Application\Port\AttemptSubject;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Tenancy\TenantId;

/**
 * Failure counters kept in an array, each expiring against the clock it is given.
 */
final class InMemoryAttemptCounter implements AttemptCounter
{
    /** @var array<string, array{count: int, expiresAt: int}> By tenant and subject, or `*` and an address's. */
    private array $counters = [];

    private ?TenantScope $scope = null;

    public function __construct(private readonly Clock $clock)
    {
    }

    /** Count a tenant's subjects in the tenant in scope; without one, every subject is the system tenant's. */
    public function inScopeOf(TenantScope $scope): self
    {
        $this->scope = $scope;

        return $this;
    }

    #[\Override]
    public function count(AttemptSubject $subject): int
    {
        $counter = $this->counters[$this->key($subject)] ?? null;

        return $counter !== null && $counter['expiresAt'] > $this->now() ? $counter['count'] : 0;
    }

    #[\Override]
    public function increment(AttemptSubject $subject, int $windowSeconds): void
    {
        $this->counters[$this->key($subject)] = [
            'count' => $this->count($subject) + 1,
            'expiresAt' => $this->now() + $windowSeconds,
        ];
    }

    #[\Override]
    public function reset(AttemptSubject ...$subjects): void
    {
        foreach ($subjects as $subject) {
            unset($this->counters[$this->key($subject)]);
        }
    }

    /** As the Redis adapter names them: a client address's across every tenant, any other in its tenant. */
    private function key(AttemptSubject $subject): string
    {
        $tenant = $subject->instanceWide ? '*' : ($this->scope?->current()->id->value ?? TenantId::SYSTEM);

        return $tenant . "\0" . $subject->name;
    }

    private function now(): int
    {
        return $this->clock->now()->getTimestamp();
    }
}
