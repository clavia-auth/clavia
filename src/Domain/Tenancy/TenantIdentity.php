<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Tenancy;

use InvalidArgumentException;

/**
 * Who a tenant is: its id and its slug, the two things about it that never change, and all a
 * request needs to know which tenant it serves (docs/design/multi-tenancy.md §4).
 *
 * The system tenant has no slug: its hosts are the instance's own (`auth.{root}`), named by
 * configuration, so it is known without reading the database.
 */
final readonly class TenantIdentity
{
    private function __construct(
        public TenantId $id,
        public ?TenantSlug $slug,
    ) {
    }

    public static function system(): self
    {
        return new self(TenantId::system(), null);
    }

    /**
     * Any tenant but the system one, which alone has no slug.
     *
     * @throws InvalidArgumentException When the id is the system tenant's.
     */
    public static function of(TenantId $id, TenantSlug $slug): self
    {
        if ($id->isSystem()) {
            throw new InvalidArgumentException('The system tenant has no slug.');
        }

        return new self($id, $slug);
    }

    public function isSystem(): bool
    {
        return $this->slug === null;
    }

    public function equals(self $other): bool
    {
        return $this->id->equals($other->id);
    }
}
