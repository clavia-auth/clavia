<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Domain\Tenancy\TenantIdentity;
use Throwable;

/** A tenant whose part of a worker's run failed; the others were served all the same. */
final readonly class TenantFailure
{
    public function __construct(public TenantIdentity $tenant, public Throwable $failure)
    {
    }
}
