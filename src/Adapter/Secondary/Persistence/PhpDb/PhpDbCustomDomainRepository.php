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
use Clavia\Domain\Tenancy\CustomDomain;
use Clavia\Domain\Tenancy\CustomDomainId;
use Clavia\Domain\Tenancy\CustomDomainName;
use Clavia\Domain\Tenancy\CustomDomainRepository;
use Clavia\Domain\Tenancy\TenantId;
use LogicException;
use Throwable;

/**
 * Custom domains in `tenant_domains` (migration 0080): the tenant's rows, but for
 * {@see tenantServedAt()}, which asks `clavia_tenant_served_at()`, the one function that reads the
 * table across tenants and answers the tenant of a domain serving alone.
 *
 * @psalm-type DomainRow = array{id: string, name: string, challenge: string, created_at: string,
 *     verified_at: string|null, failing_since: string|null, lapsed_at: string|null}
 */
final readonly class PhpDbCustomDomainRepository implements CustomDomainRepository
{
    private const string COLUMNS = 'id, name, challenge, created_at, verified_at, failing_since, lapsed_at';

    public function __construct(private Database $database)
    {
    }

    #[\Override]
    public function all(): array
    {
        /** @var list<DomainRow> $rows */
        $rows = $this->database->fetchAll(
            'SELECT ' . self::COLUMNS . ' FROM tenant_domains WHERE tenant_id = :tenant ORDER BY name',
        );

        return array_map(self::hydrate(...), $rows);
    }

    #[\Override]
    public function find(CustomDomainId $id): ?CustomDomain
    {
        /** @var DomainRow|null $row */
        $row = $this->database->fetchOne(
            'SELECT ' . self::COLUMNS . ' FROM tenant_domains WHERE tenant_id = :tenant AND id = :id',
            ['id' => $id->value],
        );

        return $row === null ? null : self::hydrate($row);
    }

    #[\Override]
    public function lockForChange(CustomDomainId $id): ?CustomDomain
    {
        if (! $this->database->inTransaction()) {
            throw new LogicException('A custom domain can only be locked inside a transaction.');
        }

        /** @var DomainRow|null $row */
        $row = $this->database->fetchOne(
            'SELECT ' . self::COLUMNS . ' FROM tenant_domains WHERE tenant_id = :tenant AND id = :id FOR UPDATE',
            ['id' => $id->value],
        );

        return $row === null ? null : self::hydrate($row);
    }

    #[\Override]
    public function holdTheSet(): void
    {
        // As the webhook endpoints are held: a lock of the transaction on a key of the set's own and the
        // tenant's, since a lock on the rows would miss the row another addition inserts.
        if (! $this->database->inTransaction()) {
            throw new LogicException('The custom domains can only be held inside a transaction.');
        }
        $this->database->fetchValue(
            "SELECT pg_advisory_xact_lock(hashtext('clavia.tenant_domains'), hashtext(CAST(:tenant AS text)))",
        );
    }

    #[\Override]
    public function add(CustomDomain $domain): void
    {
        try {
            $this->database->execute(
                <<<'SQL'
                    INSERT INTO tenant_domains (id, name, challenge, created_at, verified_at, failing_since, lapsed_at)
                    VALUES (:id, :name, :challenge, :created_at, :verified_at, :failing_since, :lapsed_at)
                    SQL,
                self::parameters($domain),
            );
        } catch (Throwable $failure) {
            throw Constraint::isUniqueViolation($failure, 'uq_tenant_domains_name')
                ? new AlreadyExists('A custom domain with this name already exists.', 0, $failure)
                : $failure;
        }
    }

    #[\Override]
    public function save(CustomDomain $domain): void
    {
        $parameters = self::parameters($domain);
        unset($parameters['name'], $parameters['challenge'], $parameters['created_at']);
        try {
            $this->database->execute(
                <<<'SQL'
                    UPDATE tenant_domains
                    SET verified_at = :verified_at, failing_since = :failing_since, lapsed_at = :lapsed_at
                    WHERE tenant_id = :tenant AND id = :id
                    SQL,
                $parameters,
            );
        } catch (Throwable $failure) {
            throw Constraint::isUniqueViolation($failure, 'uq_tenant_domains_serving')
                ? new AlreadyExists('This custom domain serves another tenant.', 0, $failure)
                : $failure;
        }
    }

    #[\Override]
    public function delete(CustomDomainId $id): void
    {
        $this->database->execute(
            'DELETE FROM tenant_domains WHERE tenant_id = :tenant AND id = :id',
            ['id' => $id->value],
        );
    }

    #[\Override]
    public function tenantServedAt(CustomDomainName $name): ?TenantId
    {
        /** @var string|null $tenant */
        $tenant = $this->database->fetchValue('SELECT clavia_tenant_served_at(:name)', ['name' => $name->value]);

        return $tenant === null ? null : TenantId::fromString($tenant);
    }

    /** @return array<string, string|null> */
    private static function parameters(CustomDomain $domain): array
    {
        return [
            'id' => $domain->id->value,
            'name' => $domain->name->value,
            'challenge' => $domain->challenge,
            'created_at' => Timestamp::toDatabase($domain->createdAt),
            'verified_at' => $domain->verifiedAt === null ? null : Timestamp::toDatabase($domain->verifiedAt),
            'failing_since' => $domain->failingSince === null ? null : Timestamp::toDatabase($domain->failingSince),
            'lapsed_at' => $domain->lapsedAt === null ? null : Timestamp::toDatabase($domain->lapsedAt),
        ];
    }

    /** @param DomainRow $row */
    private static function hydrate(array $row): CustomDomain
    {
        $challenge = $row['challenge'];
        assert($challenge !== '');

        return CustomDomain::reconstitute(
            CustomDomainId::fromString($row['id']),
            CustomDomainName::fromString($row['name']),
            $challenge,
            Timestamp::fromDatabase($row['created_at']),
            $row['verified_at'] === null ? null : Timestamp::fromDatabase($row['verified_at']),
            $row['failing_since'] === null ? null : Timestamp::fromDatabase($row['failing_since']),
            $row['lapsed_at'] === null ? null : Timestamp::fromDatabase($row['lapsed_at']),
        );
    }
}
