<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Persistence\PhpDb;

use Clavia\Domain\Client\ClientId;
use Clavia\Domain\ResourceServer\ClientGrant;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\ResourceServer\SubjectType;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;
use Clavia\Domain\Shared\Scope;
use Clavia\Domain\Shared\ScopeSet;
use LogicException;

/**
 * Client grants in `client_grants`, one row per client, API and subject type within the tenant.
 *
 * @psalm-type GrantRow = array{
 *     client_id: string,
 *     resource_server_id: string,
 *     scopes: string,
 *     created_at: string,
 *     updated_at: string,
 *     subject_type: string,
 * }
 */
final readonly class PhpDbClientGrantRepository implements ClientGrantRepository
{
    private const string COLUMNS = 'client_id, resource_server_id, subject_type, scopes, created_at, updated_at';

    private const string KEY = 'tenant_id = :tenant AND client_id = :client_id'
        . ' AND resource_server_id = :resource_server_id AND subject_type = :subject_type';

    public function __construct(private Database $database)
    {
    }

    #[\Override]
    public function find(ClientId $client, ResourceServerId $resourceServer, SubjectType $subject): ?ClientGrant
    {
        return $this->one($client, $resourceServer, $subject, '');
    }

    #[\Override]
    public function lockForIssuance(
        ClientId $client,
        ResourceServerId $resourceServer,
        SubjectType $subject,
    ): ?ClientGrant {
        // A lock outside a transaction is released by the statement that took it: it would protect nothing.
        if (! $this->database->inTransaction()) {
            throw new LogicException('A client grant can only be locked for issuance inside a transaction.');
        }

        // Shared: tokens issued under one grant at once do not wait for each other, only for a write to it,
        // whose upsert or delete takes the row's exclusive lock.
        return $this->one($client, $resourceServer, $subject, ' FOR SHARE');
    }

    #[\Override]
    public function save(ClientGrant $grant): void
    {
        $this->database->execute(
            <<<'SQL'
                INSERT INTO client_grants (client_id, resource_server_id, subject_type, scopes, created_at, updated_at)
                VALUES (:client_id, :resource_server_id, :subject_type, CAST(:scopes AS jsonb), :created_at,
                    :updated_at)
                ON CONFLICT (tenant_id, client_id, resource_server_id, subject_type)
                    DO UPDATE SET scopes = EXCLUDED.scopes, updated_at = EXCLUDED.updated_at
                SQL,
            [
                'client_id' => $grant->clientId->value,
                'resource_server_id' => $grant->resourceServerId->value,
                'subject_type' => $grant->subject->value,
                'scopes' => Jsonb::encode($grant->scopes->toList()),
                'created_at' => Timestamp::toDatabase($grant->createdAt),
                'updated_at' => Timestamp::toDatabase($grant->updatedAt),
            ],
        );
    }

    #[\Override]
    public function remove(ClientId $client, ResourceServerId $resourceServer, SubjectType $subject): bool
    {
        return $this->database->execute(
            'DELETE FROM client_grants WHERE ' . self::KEY,
            self::key($client, $resourceServer, $subject),
        ) > 0;
    }

    #[\Override]
    public function forClient(ClientId $client, SubjectType $subject, PageRequest $request): Page
    {
        return $this->page('client_id', $client->value, 'resource_server_id', $subject, $request);
    }

    #[\Override]
    public function forResourceServer(
        ResourceServerId $resourceServer,
        SubjectType $subject,
        PageRequest $request,
    ): Page {
        return $this->page('resource_server_id', $resourceServer->value, 'client_id', $subject, $request);
    }

    /**
     * @return array{client_id: string, resource_server_id: string, subject_type: string}
     */
    private static function key(ClientId $client, ResourceServerId $resourceServer, SubjectType $subject): array
    {
        return [
            'client_id' => $client->value,
            'resource_server_id' => $resourceServer->value,
            'subject_type' => $subject->value,
        ];
    }

    private function one(
        ClientId $client,
        ResourceServerId $resourceServer,
        SubjectType $subject,
        string $lock,
    ): ?ClientGrant {
        /** @var GrantRow|null $row */
        $row = $this->database->fetchOne(
            'SELECT ' . self::COLUMNS . ' FROM client_grants WHERE ' . self::KEY . $lock,
            self::key($client, $resourceServer, $subject),
        );

        return $row === null ? null : self::grant($row);
    }

    /**
     * The grants of `$subject` whose `$column` is `$value`, oldest first, the other key breaking ties.
     *
     * @param 'client_id'|'resource_server_id' $column
     * @param 'client_id'|'resource_server_id' $tieBreaker
     *
     * @return Page<ClientGrant>
     */
    private function page(
        string $column,
        string $value,
        string $tieBreaker,
        SubjectType $subject,
        PageRequest $request,
    ): Page {
        $where = "WHERE tenant_id = :tenant AND {$column} = :value AND subject_type = :subject_type";
        /** @var int|string $total */
        $total = $this->database->fetchValue(
            "SELECT count(*) FROM client_grants {$where}",
            ['value' => $value, 'subject_type' => $subject->value],
        );
        /** @var list<GrantRow> $rows */
        $rows = $this->database->fetchAll(
            'SELECT ' . self::COLUMNS . " FROM client_grants {$where}"
                . " ORDER BY created_at, {$tieBreaker} LIMIT :limit OFFSET :offset",
            [
                'value' => $value,
                'subject_type' => $subject->value,
                'limit' => $request->perPage,
                'offset' => $request->offset(),
            ],
        );

        return new Page(array_map(self::grant(...), $rows), max(0, (int) $total), $request);
    }

    /**
     * @param GrantRow $row
     */
    private static function grant(array $row): ClientGrant
    {
        return ClientGrant::reconstitute(
            ClientId::fromString($row['client_id']),
            ResourceServerId::fromString($row['resource_server_id']),
            ScopeSet::of(...array_map(Scope::fromString(...), Jsonb::decodeStrings($row['scopes']))),
            Timestamp::fromDatabase($row['created_at']),
            Timestamp::fromDatabase($row['updated_at']),
            SubjectType::from($row['subject_type']),
        );
    }
}
