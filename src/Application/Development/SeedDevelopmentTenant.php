<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Development;

use Clavia\Application\Tenancy\CreatedTenant;
use Clavia\Application\Tenancy\CreateTenant;
use Clavia\Application\Tenancy\ReadTenants;
use LogicException;

/**
 * A second tenant for development, `acme` (docs/design/multi-tenancy.md §9, slice 10), so both tenants' hosts
 * can be tried side by side. Made once: a rerun keeps it as it is. Its administrator is the development user's
 * address, invited by mail (the `console` backend's outbox, `clavia mail:outbox`).
 */
final readonly class SeedDevelopmentTenant
{
    public const string SLUG = 'acme';

    public function __construct(
        private ReadTenants $read,
        private CreateTenant $create,
        private bool $isDevelopment,
    ) {
    }

    /**
     * @return CreatedTenant|null Null when it existed already.
     *
     * @throws LogicException When this is not a development deployment, or not the system tenant's scope.
     */
    public function __invoke(string $administrator): ?CreatedTenant
    {
        if (! $this->isDevelopment) {
            throw new LogicException('Refusing to seed development data outside a development deployment.');
        }
        if ($this->read->bySlug(self::SLUG) !== null) {
            return null;
        }

        return ($this->create)(self::SLUG, 'Acme', $administrator, '127.0.0.1');
    }
}
