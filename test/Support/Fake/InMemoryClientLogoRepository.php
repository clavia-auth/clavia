<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientLogo;
use Clavia\Domain\Client\ClientLogoRepository;

final class InMemoryClientLogoRepository implements ClientLogoRepository
{
    use TenantPartitioned;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['logos'];

    /** @var array<string, ClientLogo> */
    private array $logos = [];

    #[\Override]
    public function save(ClientLogo $logo): void
    {
        $this->partition();
        $this->logos[$logo->clientId->value] = $logo;
    }

    #[\Override]
    public function find(ClientId $clientId): ?ClientLogo
    {
        $this->partition();
        return $this->logos[$clientId->value] ?? null;
    }

    #[\Override]
    public function versionOf(ClientId $clientId): ?string
    {
        $this->partition();
        return $this->find($clientId)?->version;
    }

    #[\Override]
    public function versionsOf(array $clientIds): array
    {
        $this->partition();
        $versions = [];
        foreach ($clientIds as $id) {
            $logo = $this->logos[$id->value] ?? null;
            if ($logo !== null) {
                $versions[$id->value] = $logo->version;
            }
        }

        return $versions;
    }

    #[\Override]
    public function delete(ClientId $clientId): bool
    {
        $this->partition();
        $had = isset($this->logos[$clientId->value]);
        unset($this->logos[$clientId->value]);

        return $had;
    }
}
