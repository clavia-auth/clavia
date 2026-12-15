<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Persistence\PhpDb;

use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantRepository;
use Clavia\Domain\Tenancy\TenantSlug;
use Throwable;

/**
 * The tenants, in `tenants` (migration `0070_tenants`), the system tenant's row included.
 */
final readonly class PhpDbTenantRepository implements TenantRepository
{
    public function __construct(private Database $database)
    {
    }

    #[\Override]
    public function add(Tenant $tenant): void
    {
        try {
            $this->database->execute(
                <<<'SQL'
                    INSERT INTO tenants (id, slug, name, is_system, created_at)
                    VALUES (:id, :slug, :name, :is_system, :created_at)
                    SQL,
                [
                    'id' => $tenant->id->value,
                    'slug' => $tenant->slug?->value,
                    'name' => $tenant->name->value,
                    'is_system' => $tenant->isSystem(),
                    'created_at' => Timestamp::toDatabase($tenant->createdAt),
                ],
            );
        } catch (Throwable $failure) {
            if (Constraint::isUniqueViolation($failure, 'uq_tenants_slug')) {
                throw new AlreadyExists('A tenant with that slug exists.', 0, $failure);
            }

            throw $failure;
        }
    }

    #[\Override]
    public function bySlug(TenantSlug $slug): ?Tenant
    {
        /** @var array{id: string, name: string, created_at: string}|null $row */
        $row = $this->database->fetchOne(
            'SELECT id, name, created_at FROM tenants WHERE slug = :slug',
            ['slug' => $slug->value],
        );

        return $row === null ? null : Tenant::restore(
            TenantId::fromString($row['id']),
            $slug,
            TenantName::fromString($row['name']),
            Timestamp::fromDatabase($row['created_at']),
        );
    }
}
