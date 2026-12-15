<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

/**
 * What an {@see AttemptCounter} counts for: a tenant's subject (an account, a client, a person, an address
 * to mail), counted in the tenant in scope, or a client address ({@see AddressCounter}), counted across
 * every tenant. Which one is a decision made where the counter is used, never guessed from a name.
 */
final readonly class AttemptSubject
{
    /** @param non-empty-string $name */
    private function __construct(public string $name, public bool $instanceWide)
    {
    }

    /** @param non-empty-string $name As `account:<address>`, `oauth-client:<id>`. */
    public static function inTenant(string $name): self
    {
        return new self($name, false);
    }

    public static function perAddress(AddressCounter $counter, string $clientAddress): self
    {
        return new self($counter->value . ':' . $clientAddress, true);
    }
}
