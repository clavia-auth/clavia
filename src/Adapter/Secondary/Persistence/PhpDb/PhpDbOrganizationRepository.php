<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Persistence\PhpDb;

use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationMetadata;
use Clavia\Domain\Organization\OrganizationName;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;
use DateTimeImmutable;
use LogicException;
use Throwable;

/**
 * Organisations in `organizations`, their members in `organization_members` (migration `0073`), each statement
 * naming its tenant (`:tenant`). `uq_organizations_name` decides whether a name is taken.
 *
 * @psalm-type OrganizationRow = array{id: string, name: string, display_name: string, metadata: string,
 *                                     created_at: string}
 */
final readonly class PhpDbOrganizationRepository implements OrganizationRepository
{
    private const string COLUMNS = 'id, name, display_name, metadata, created_at';

    public function __construct(private Database $database)
    {
    }

    #[\Override]
    public function find(OrganizationId $id): ?Organization
    {
        return $this->one('id = :key', $id->value);
    }

    #[\Override]
    public function lockForChange(OrganizationId $id): ?Organization
    {
        // Outside a transaction the lock would end with the statement, and the change it guards would be saved over
        // whatever another request wrote in between.
        if (! $this->database->inTransaction()) {
            throw new LogicException('An organization can only be locked inside a transaction.');
        }

        return $this->one('id = :key FOR UPDATE', $id->value);
    }

    #[\Override]
    public function findByName(OrganizationName $name): ?Organization
    {
        return $this->one('name = :key', $name->value);
    }

    #[\Override]
    public function save(Organization $organization): void
    {
        try {
            $this->database->execute(
                <<<'SQL'
                    INSERT INTO organizations (id, name, display_name, metadata, created_at)
                    VALUES (:id, :name, :display_name, CAST(:metadata AS jsonb), :created_at)
                    ON CONFLICT (tenant_id, id) DO UPDATE SET
                        name = EXCLUDED.name,
                        display_name = EXCLUDED.display_name,
                        metadata = EXCLUDED.metadata
                    SQL,
                [
                    'id' => $organization->id->value,
                    'name' => $organization->name->value,
                    'display_name' => $organization->displayName,
                    'metadata' => $organization->metadata->toJson(),
                    'created_at' => Timestamp::toDatabase($organization->createdAt),
                ],
            );
        } catch (Throwable $failure) {
            throw Constraint::isUniqueViolation($failure, 'uq_organizations_name')
                ? new AlreadyExists('An organization with this name already exists.', 0, $failure)
                : $failure;
        }
    }

    #[\Override]
    public function delete(OrganizationId $id): void
    {
        $this->database->execute(
            'DELETE FROM organizations WHERE tenant_id = :tenant AND id = :id',
            ['id' => $id->value],
        );
    }

    #[\Override]
    public function page(PageRequest $request): Page
    {
        $search = Search::across($request, ['name', 'display_name']);
        /** @var int|string $total */
        $total = $this->database->fetchValue(
            'SELECT count(*) FROM organizations ' . $search->where,
            $search->parameters,
        );
        /** @var list<OrganizationRow> $rows */
        $rows = $this->database->fetchAll(
            'SELECT ' . self::COLUMNS . ' FROM organizations ' . $search->where
            . ' ORDER BY created_at DESC, id LIMIT :limit OFFSET :offset',
            $search->pageParameters($request),
        );

        return new Page(array_map(self::hydrate(...), $rows), max(0, (int) $total), $request);
    }

    #[\Override]
    public function addMember(OrganizationId $organization, UserId $user, DateTimeImmutable $at): bool
    {
        return $this->database->execute(
            <<<'SQL'
                INSERT INTO organization_members (organization_id, user_id, joined_at)
                VALUES (:organization_id, :user_id, :joined_at)
                ON CONFLICT (tenant_id, organization_id, user_id) DO NOTHING
                SQL,
            [
                'organization_id' => $organization->value,
                'user_id' => $user->value,
                'joined_at' => Timestamp::toDatabase($at),
            ],
        ) === 1;
    }

    #[\Override]
    public function removeMember(OrganizationId $organization, UserId $user): bool
    {
        return $this->database->execute(
            <<<'SQL'
                DELETE FROM organization_members
                WHERE tenant_id = :tenant AND organization_id = :organization_id AND user_id = :user_id
                SQL,
            ['organization_id' => $organization->value, 'user_id' => $user->value],
        ) === 1;
    }

    #[\Override]
    public function isMember(OrganizationId $organization, UserId $user): bool
    {
        return $this->database->fetchValue(
            <<<'SQL'
                SELECT 1 FROM organization_members
                WHERE tenant_id = :tenant AND organization_id = :organization_id AND user_id = :user_id
                SQL,
            ['organization_id' => $organization->value, 'user_id' => $user->value],
        ) !== null;
    }

    #[\Override]
    public function members(OrganizationId $organization, PageRequest $request): Page
    {
        /** @var int|string $total */
        $total = $this->database->fetchValue(
            'SELECT count(*) FROM organization_members'
            . ' WHERE tenant_id = :tenant AND organization_id = :organization_id',
            ['organization_id' => $organization->value],
        );
        /** @var list<string> $ids */
        $ids = array_column($this->database->fetchAll(
            <<<'SQL'
                SELECT user_id FROM organization_members
                WHERE tenant_id = :tenant AND organization_id = :organization_id
                ORDER BY joined_at DESC, user_id LIMIT :limit OFFSET :offset
                SQL,
            ['organization_id' => $organization->value, 'limit' => $request->perPage, 'offset' => $request->offset()],
        ), 'user_id');

        return new Page(
            array_map(static fn (string $id): UserId => UserId::fromString($id), $ids),
            max(0, (int) $total),
            $request,
        );
    }

    #[\Override]
    public function organizationsOf(UserId $user): array
    {
        /** @var list<OrganizationRow> $rows */
        $rows = $this->database->fetchAll(
            <<<'SQL'
                SELECT organizations.id, organizations.name, organizations.display_name, organizations.metadata,
                    organizations.created_at
                FROM organizations
                JOIN organization_members
                    ON organization_members.tenant_id = organizations.tenant_id
                    AND organization_members.organization_id = organizations.id
                WHERE organizations.tenant_id = :tenant AND organization_members.user_id = :user_id
                ORDER BY organizations.name
                SQL,
            ['user_id' => $user->value],
        );

        return array_map(self::hydrate(...), $rows);
    }

    private function one(string $condition, string $key): ?Organization
    {
        /** @var OrganizationRow|null $row */
        $row = $this->database->fetchOne(
            'SELECT ' . self::COLUMNS . ' FROM organizations WHERE tenant_id = :tenant AND ' . $condition,
            ['key' => $key],
        );

        return $row === null ? null : self::hydrate($row);
    }

    /** @param OrganizationRow $row */
    private static function hydrate(array $row): Organization
    {
        return Organization::define(
            OrganizationId::fromString($row['id']),
            OrganizationName::fromString($row['name']),
            $row['display_name'],
            OrganizationMetadata::fromJson($row['metadata']),
            Timestamp::fromDatabase($row['created_at']),
        );
    }
}
