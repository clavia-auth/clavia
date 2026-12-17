<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Application\Port\DnsTxtRecords;

/** A zone a test writes: what it publishes at a name, its records are, until it withdraws them. */
final class FakeDnsTxtRecords implements DnsTxtRecords
{
    /** @var array<string, list<string>> By name. */
    private array $records = [];

    /** @var list<string> The names asked, in order. */
    public array $asked = [];

    public function publish(string $name, string $value): void
    {
        $this->records[strtolower($name)][] = $value;
    }

    public function withdraw(string $name): void
    {
        unset($this->records[strtolower($name)]);
    }

    #[\Override]
    public function at(string $name): array
    {
        $this->asked[] = $name;

        return $this->records[strtolower($name)] ?? [];
    }
}
