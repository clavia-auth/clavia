<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Http;

/**
 * What {@see HttpClientKeySets} remembers of the key sets clients publish, by `jwks_uri`: the document
 * last read and when, and the claim on the next fetch that keeps their rate bounded.
 */
interface ClientKeyCache
{
    /**
     * @return array{document: string, fetchedAt: int}|null
     */
    public function read(string $jwksUri): ?array;

    /**
     * Keep `$document`, read at `$fetchedAt` (a Unix time), for `$keepSeconds`: long past its freshness,
     * as the last good set to fall back on when a later fetch fails.
     *
     * @param positive-int $keepSeconds
     */
    public function write(string $jwksUri, string $document, int $fetchedAt, int $keepSeconds): void;

    /**
     * Whether this caller may fetch `$jwksUri` now: true for the first to ask in the window of `$seconds` that
     * `$now` (a Unix time, this server's clock) falls in, false for everyone else in it.
     *
     * @param positive-int $seconds
     */
    public function claimFetch(string $jwksUri, int $now, int $seconds): bool;
}
