<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Redis;

use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Shared\Digest;

/**
 * Builds Redis keys: `<prefix>:<tenant id>:<identifier>` for a tenant's state, `<prefix>:<identifier>` for
 * what is the instance's (docs/design/multi-tenancy.md §2, *Redis*; §4).
 *
 * **A tenant's state** (a session, a sign-in handle, a device code, a counter per account) is keyed by the
 * tenant in scope, read at each call: a session id, a handle or a code found by one tenant means nothing to
 * another, and outside a scope no key is built at all ({@see \Clavia\Application\Tenancy\NoTenantInScope}).
 *
 * **The instance's** is named so, one store at a time, each a decision of its own: the counters per client
 * address (an attacker's budget must not multiply with the number of tenants), DPoP's nonces and replayed
 * proofs (stricter across tenants than within one), the caches of what a provider publishes, the metrics.
 *
 * Anything a browser could present is digested first, so reading Redis (a dump, `MONITOR`, a log of slow
 * commands) never yields something to present.
 */
final readonly class Keys
{
    public function __construct(private TenantScope $scope)
    {
    }

    /** A tenant's state reached through a secret: a session cookie, a login-state handle, a device code. */
    public function forSecret(string $prefix, #[\SensitiveParameter] string $secret): string
    {
        return $prefix . ':' . $this->tenant() . ':' . Digest::of($secret)->toString();
    }

    /** A tenant's state indexed by something that is not a secret: a user id, a `sid`. */
    public function forIdentifier(string $prefix, string $identifier): string
    {
        return $prefix . ':' . $this->tenant() . ':' . $identifier;
    }

    /** The instance's, reached through a secret or an address: digested, and named the same in every tenant. */
    public static function instanceWide(string $prefix, #[\SensitiveParameter] string $secret): string
    {
        return $prefix . ':' . Digest::of($secret)->toString();
    }

    /** The instance's, indexed by something that is not a secret: a metric's name, a window, a reference. */
    public static function instanceWideIdentifier(string $prefix, string $identifier): string
    {
        return $prefix . ':' . $identifier;
    }

    private function tenant(): string
    {
        return $this->scope->current()->id->value;
    }
}
