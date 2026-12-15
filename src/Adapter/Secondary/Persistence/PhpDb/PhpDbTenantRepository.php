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
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantRepository;
use Clavia\Domain\Tenancy\TenantSlug;
use LogicException;
use Throwable;

/**
 * The tenants, in `tenants` (migration `0070_tenants`), the system tenant's row included. Every tenant reads
 * them (a request's host is resolved before any tenant is in scope); only the system tenant's scope writes
 * them, which the table's policies hold.
 *
 * @psalm-type TenantRow = array{id: string, slug: string|null, name: string, created_at: string}
 */
final readonly class PhpDbTenantRepository implements TenantRepository
{
    private const string COLUMNS = 'id, slug, name, created_at';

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
    public function find(TenantId $id): ?Tenant
    {
        return $this->one('SELECT ' . self::COLUMNS . ' FROM tenants WHERE id = :id', ['id' => $id->value]);
    }

    #[\Override]
    public function identities(): array
    {
        /** @var list<array{id: string, slug: string|null}> $rows */
        $rows = $this->database->fetchAll('SELECT id, slug FROM tenants ORDER BY id');

        return array_map(
            static fn (array $row): TenantIdentity => $row['slug'] === null
                ? TenantIdentity::system()
                : TenantIdentity::of(TenantId::fromString($row['id']), TenantSlug::fromString($row['slug'])),
            $rows,
        );
    }

    #[\Override]
    public function bySlug(TenantSlug $slug): ?Tenant
    {
        return $this->one('SELECT ' . self::COLUMNS . ' FROM tenants WHERE slug = :slug', ['slug' => $slug->value]);
    }

    #[\Override]
    public function lockForChange(TenantId $id): ?Tenant
    {
        if (! $this->database->inTransaction()) {
            throw new LogicException('A tenant can only be locked inside a transaction.');
        }

        return $this->one('SELECT ' . self::COLUMNS . ' FROM tenants WHERE id = :id FOR UPDATE', ['id' => $id->value]);
    }

    #[\Override]
    public function save(Tenant $tenant): void
    {
        $this->database->execute(
            'UPDATE tenants SET name = :name WHERE id = :id',
            ['name' => $tenant->name->value, 'id' => $tenant->id->value],
        );
    }

    #[\Override]
    public function delete(TenantId $id): void
    {
        // Every table's key to the tenant cascades: its accounts, clients, tokens, keys and trail go with it.
        $this->database->execute('DELETE FROM tenants WHERE id = :id AND NOT is_system', ['id' => $id->value]);
    }

    #[\Override]
    public function page(PageRequest $request, ?array $ids = null): Page
    {
        // The tenants are the instance's: the one list that does not lead with the tenant in scope.
        $search = Search::acrossTheInstance($request, ['slug', 'name']);
        if ($ids !== null) {
            $search = $search->among('id', array_map(static fn (TenantId $id): string => $id->value, $ids), 'uuid');
        }
        /** @var int|string $total */
        $total = $this->database->fetchValue('SELECT count(*) FROM tenants ' . $search->where, $search->parameters);
        /** @var list<TenantRow> $rows */
        $rows = $this->database->fetchAll(
            'SELECT ' . self::COLUMNS . ' FROM tenants ' . $search->where
            . ' ORDER BY created_at DESC, id LIMIT :limit OFFSET :offset',
            $search->pageParameters($request),
        );

        return new Page(array_map(self::hydrate(...), $rows), max(0, (int) $total), $request);
    }

    /**
     * @param array<string, scalar|null> $parameters
     */
    private function one(string $sql, array $parameters): ?Tenant
    {
        /** @var TenantRow|null $row */
        $row = $this->database->fetchOne($sql, $parameters);

        return $row === null ? null : self::hydrate($row);
    }

    /**
     * @param TenantRow $row
     */
    private static function hydrate(array $row): Tenant
    {
        return Tenant::restore(
            TenantId::fromString($row['id']),
            $row['slug'] === null ? null : TenantSlug::fromString($row['slug']),
            TenantName::fromString($row['name']),
            Timestamp::fromDatabase($row['created_at']),
        );
    }
}
