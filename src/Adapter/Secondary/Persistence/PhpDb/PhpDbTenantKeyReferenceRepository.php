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
use Clavia\Domain\Tenancy\KeyReferences;
use Clavia\Domain\Tenancy\KeyUsage;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantKeyReferenceRepository;
use Clavia\Domain\Tenancy\TenantKeyReferences;
use Throwable;

/**
 * The keys tenants keep at the providers, in `tenant_key_references` (migration 0081): one row per reference, its
 * usage and its state. The policies let the system tenant's scope alone write, and a tenant read its own rows; this
 * repository names the tenant it reads or writes, as the system tenant's operators name it.
 */
final readonly class PhpDbTenantKeyReferenceRepository implements TenantKeyReferenceRepository
{
    public function __construct(private Database $database)
    {
    }

    #[\Override]
    public function of(TenantId $tenant): TenantKeyReferences
    {
        /** @var list<array{usage: string, state: string, reference: string}> $rows */
        $rows = $this->database->fetchAll(
            'SELECT usage, state, reference FROM tenant_key_references WHERE tenant_id = :id '
            . 'ORDER BY usage, state, position',
            ['id' => $tenant->value],
        );
        $byUsage = [];
        foreach ($rows as $row) {
            $byUsage[$row['usage']][$row['state']][] = $row['reference'];
        }
        $keys = [];
        foreach ($byUsage as $usage => $states) {
            $kind = KeyUsage::from($usage);
            $keys[$kind->value] = KeyReferences::of(
                $kind,
                $states['active'][0] ?? '',
                $states['next'][0] ?? null,
                $states['retired'] ?? [],
            );
        }

        return TenantKeyReferences::of($keys);
    }

    #[\Override]
    public function replace(TenantId $tenant, KeyUsage $usage, KeyReferences $references): void
    {
        $this->database->execute(
            'DELETE FROM tenant_key_references WHERE tenant_id = :id AND usage = :usage',
            ['id' => $tenant->value, 'usage' => $usage->value],
        );
        $rows = [['active', 0, $references->active]];
        if ($references->next !== null) {
            $rows[] = ['next', 0, $references->next];
        }
        foreach ($references->retired as $position => $reference) {
            $rows[] = ['retired', $position, $reference];
        }
        try {
            foreach ($rows as [$state, $position, $reference]) {
                $this->database->execute(
                    'INSERT INTO tenant_key_references (tenant_id, usage, state, position, reference) '
                    . 'VALUES (:id, :usage, :state, :position, :reference)',
                    [
                        'id' => $tenant->value,
                        'usage' => $usage->value,
                        'state' => $state,
                        'position' => $position,
                        'reference' => $reference,
                    ],
                );
            }
        } catch (Throwable $failure) {
            throw Constraint::isUniqueViolation($failure, 'uq_tenant_key_references_reference')
                ? new AlreadyExists('A key reference names another tenant\'s key.', 0, $failure)
                : $failure;
        }
    }
}
