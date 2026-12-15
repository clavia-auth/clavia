<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Redis;

use Clavia\Application\Port\AttemptCounter;
use Clavia\Application\Port\AttemptSubject;

/**
 * Failure counters in Redis: `login-attempts:<sha256 of the subject>` → an integer whose
 * time-to-live is the window. Hashed so the store never holds an email or an address.
 */
final readonly class RedisAttemptCounter implements AttemptCounter
{
    private const string PREFIX = 'login-attempts';

    public function __construct(private RedisConnection $redis, private Keys $keys)
    {
    }

    #[\Override]
    public function count(AttemptSubject $subject): int
    {
        $value = $this->redis->client()->get($this->key($subject));

        return is_string($value) && ctype_digit($value) ? (int) $value : 0;
    }

    #[\Override]
    public function increment(AttemptSubject $subject, int $windowSeconds): void
    {
        $key = $this->key($subject);

        // One transaction: no moment in which the counter exists without an expiry.
        $client = $this->redis->client();
        $client->multi();
        $client->incr($key);
        $client->expire($key, $windowSeconds);
        $client->exec();
    }

    #[\Override]
    public function reset(AttemptSubject ...$subjects): void
    {
        if ($subjects !== []) {
            $this->redis->client()->del(array_map($this->key(...), $subjects));
        }
    }

    /** A client address's counter is the instance's; any other, the tenant in scope's. */
    private function key(AttemptSubject $subject): string
    {
        return $subject->instanceWide
            ? Keys::instanceWide(self::PREFIX, $subject->name)
            : $this->keys->forSecret(self::PREFIX, $subject->name);
    }
}
