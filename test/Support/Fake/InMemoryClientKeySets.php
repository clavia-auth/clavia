<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Application\Port\ClientKeySets;
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\Client\JwksUri;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\InvalidValue;

/**
 * {@see ClientKeySets} over what a test says each URL serves, with the adapter's cache and rate bound, held
 * to the same contract (`ClientKeySetsContract`). `$fetches` counts the reads that reached a URL.
 */
final class InMemoryClientKeySets implements ClientKeySets
{
    /** @var array<string, string|null> What each URL serves; null when it cannot be read. */
    private array $published = [];

    /** @var array<string, array{document: string, fetchedAt: int}> */
    private array $cache = [];

    /** @var array<string, int> The window each URL was last read in. */
    private array $lastWindow = [];

    public int $fetches = 0;

    public function __construct(private readonly Clock $clock)
    {
    }

    /** What `$uri` serves from now on: a document, or null for a URL that cannot be read. */
    public function publish(string $uri, ?string $document): void
    {
        $this->published[$uri] = $document;
    }

    #[\Override]
    public function current(JwksUri $uri): ?ClientJwks
    {
        $cached = $this->cache[$uri->uri->value] ?? null;
        if ($cached !== null && $this->now() - $cached['fetchedAt'] < self::CACHE_SECONDS) {
            return self::parsed($cached['document']);
        }

        return $this->refreshed($uri) ?? ($cached === null ? null : self::parsed($cached['document']));
    }

    #[\Override]
    public function refreshed(JwksUri $uri): ?ClientJwks
    {
        $url = $uri->uri->value;
        $window = intdiv($this->now(), self::MIN_SECONDS_BETWEEN_FETCHES);
        if (($this->lastWindow[$url] ?? null) === $window) {
            return null;
        }
        $this->lastWindow[$url] = $window;
        $this->fetches++;

        $document = $this->published[$url] ?? null;
        $keys = $document === null ? null : self::parsed($document);
        if ($keys !== null) {
            $this->cache[$url] = ['document' => $keys->toJson(), 'fetchedAt' => $this->now()];
        }

        return $keys;
    }

    private function now(): int
    {
        return $this->clock->now()->getTimestamp();
    }

    private static function parsed(string $document): ?ClientJwks
    {
        try {
            return ClientJwks::fromJson($document);
        } catch (InvalidValue) {
            return null;
        }
    }
}
