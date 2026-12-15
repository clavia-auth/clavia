<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Redis;

use Clavia\Adapter\Secondary\Http\ClientKeyCache;
use Clavia\Domain\Shared\Digest;
use JsonException;

/**
 * Clients' published key sets in Redis (docs/design/signed-authorization-requests.md §5.5): the document
 * and when it was read under `client-jwks:<digest of the URI>`, and the claim on each window's fetch under
 * `client-jwks-fetch:<digest of the URI>:<window>`, taken with `SET NX EX` so one caller wins it. The window
 * is counted on this server's clock, as the document's age is. The URI is digested to keep the key short,
 * not because it is a secret.
 */
final readonly class RedisClientKeyCache implements ClientKeyCache
{
    private const string PREFIX = 'client-jwks';
    private const string FETCH_PREFIX = 'client-jwks-fetch';

    public function __construct(private RedisConnection $redis, private Keys $keys)
    {
    }

    #[\Override]
    public function read(string $jwksUri): ?array
    {
        /** @var mixed $raw */
        $raw = $this->redis->client()->get($this->key(self::PREFIX, $jwksUri));
        if (! is_string($raw)) {
            return null;
        }

        try {
            /** @var mixed $entry */
            $entry = json_decode($raw, true, 4, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }
        /** @var mixed $document */
        $document = is_array($entry) ? ($entry['document'] ?? null) : null;
        /** @var mixed $fetchedAt */
        $fetchedAt = is_array($entry) ? ($entry['fetched_at'] ?? null) : null;

        return is_string($document) && is_int($fetchedAt) ? ['document' => $document, 'fetchedAt' => $fetchedAt] : null;
    }

    #[\Override]
    public function write(string $jwksUri, string $document, int $fetchedAt, int $keepSeconds): void
    {
        $this->redis->client()->setex(
            $this->key(self::PREFIX, $jwksUri),
            $keepSeconds,
            json_encode(['document' => $document, 'fetched_at' => $fetchedAt], JSON_THROW_ON_ERROR),
        );
    }

    #[\Override]
    public function claimFetch(string $jwksUri, int $now, int $seconds): bool
    {
        $key = $this->key(self::FETCH_PREFIX, $jwksUri) . ':' . intdiv($now, $seconds);

        // Kept two windows, so a clock a little ahead of Redis's never finds its claim gone.
        return $this->redis->client()->set($key, '1', ['nx', 'ex' => 2 * $seconds]) === true;
    }

    private function key(string $prefix, string $jwksUri): string
    {
        return $this->keys->forIdentifier($prefix, Digest::of($jwksUri)->toString());
    }
}
