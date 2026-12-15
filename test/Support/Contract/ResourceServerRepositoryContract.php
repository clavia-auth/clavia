<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Domain\Authorization\AuthorizationModel;
use Clavia\Domain\Authorization\AuthorizationModelId;
use Clavia\Domain\Authorization\AuthorizationSettings;
use Clavia\Domain\Authorization\StoreId;
use Clavia\Domain\Claims\ClaimMapping;
use Clavia\Domain\Claims\ClaimMappings;
use Clavia\Domain\Claims\ClaimName;
use Clavia\Domain\Claims\ClaimSource;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\ResourceServer\ClientGrant;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Clavia\Domain\ResourceServer\Permission;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\ResourceServer\SubjectType;
use Clavia\Domain\ResourceServer\UserAccess;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\PageRequest;
use Clavia\Domain\Shared\ScopeSet;
use DateTimeImmutable;
use LogicException;
use PHPUnit\Framework\Attributes\Test;

/**
 * What every {@see ResourceServerRepository} and {@see ClientGrantRepository} does.
 */
trait ResourceServerRepositoryContract
{
    abstract protected function resourceServers(): ResourceServerRepository;

    abstract protected function transactional(callable $work): mixed;

    #[Test]
    public function anApiIsLockedForAChangeInsideATransaction(): void
    {
        $api = $this->anApi('https://lockable.example/api/', ['read:things']);
        $this->resourceServers()->save($api);

        self::assertNotNull($this->transactional(
            fn (): ?ResourceServer => $this->resourceServers()->lockForChange($api->id),
        ));
        $nowhere = ResourceServerId::fromString('rs_0000000000000000');
        self::assertNull($this->transactional(
            fn (): ?ResourceServer => $this->resourceServers()->lockForChange($nowhere),
        ));
    }

    #[Test]
    public function lockingAnApiOutsideATransactionIsRefused(): void
    {
        $api = $this->anApi('https://lockable.example/api/', ['read:things']);
        $this->resourceServers()->save($api);

        $this->expectException(LogicException::class);

        $this->resourceServers()->lockForChange($api->id);
    }

    abstract protected function clientGrants(): ClientGrantRepository;

    /** A client that exists in the storage under test, for a grant to belong to. */
    abstract protected function aClient(string $clientId): ClientId;

    #[Test]
    public function aSavedApiIsFoundByIdAndByIdentifierWithItsPermissions(): void
    {
        $api = $this->anApi('https://invoices.example/api/', ['invoices:write', 'invoices:read']);
        $this->resourceServers()->save($api);

        $byId = $this->resourceServers()->find($api->id);
        $byIdentifier = $this->resourceServers()->findByIdentifier(
            Audience::fromString('https://invoices.example/api/'),
        );

        self::assertNotNull($byId);
        self::assertNotNull($byIdentifier);
        self::assertTrue($byIdentifier->id->equals($api->id));
        self::assertSame('Invoices', $byId->name);
        self::assertSame('https://invoices.example/api/', $byId->identifier->value);
        self::assertSame('invoices:read invoices:write', $byId->permissionScopes()->toString());
        self::assertSame('Read invoices:read', $byId->permissions[0]->description);
        self::assertEquals(new DateTimeImmutable('2026-01-15T10:00:00Z'), $byId->createdAt);
    }

    #[Test]
    public function itsCustomClaimsAreSavedAndReadBackWhole(): void
    {
        $api = $this->anApi('https://reports.example/api/', ['read:reports']);
        $this->resourceServers()->save($api);
        self::assertTrue($this->resourceServers()->find($api->id)?->claims->isEmpty());

        $claims = ClaimMappings::of([
            ClaimMapping::forApi(
                ClaimName::fromString('https://example.com/plan', onAnApi: true),
                ClaimSource::fromString('app_metadata.plan'),
            ),
            ClaimMapping::forApi(ClaimName::fromString('roles', onAnApi: true), ClaimSource::fromString('roles')),
            ClaimMapping::forApi(
                ClaimName::fromString('deployment', onAnApi: true),
                ClaimSource::fromString('constant', '{"region":"eu","n":2.5}'),
            ),
        ]);
        $this->resourceServers()->save($api->withClaims($claims));

        self::assertSame($claims->toJson(), $this->resourceServers()->find($api->id)?->claims->toJson());
        self::assertSame(
            $claims->toJson(),
            $this->resourceServers()->findByIdentifier(
                Audience::fromString('https://reports.example/api/'),
            )?->claims->toJson(),
        );
    }

    #[Test]
    public function itsAuthorizationSettingsAreSavedAndReadBackWhole(): void
    {
        $api = $this->anApi('https://documents.example/api/', ['read:documents']);
        $this->resourceServers()->save($api);
        self::assertNull($this->resourceServers()->find($api->id)?->authorization);

        $settings = AuthorizationSettings::of(
            true,
            StoreId::fromString('01JAAAAAAAAAAAAAAAAAAAAAAA'),
            AuthorizationModelId::fromString('01JBBBBBBBBBBBBBBBBBBBBBBB'),
            AuthorizationModel::fromJson(DecisionEngineContract::MODEL),
            [$this->aClient('documents-backend'), $this->aClient('documents-jobs')],
            true,
        );
        $this->resourceServers()->save($api->withAuthorization($settings));

        $stored = $this->resourceServers()->find($api->id)?->authorization;
        self::assertNotNull($stored);
        self::assertTrue($stored->enabled);
        self::assertSame('01JAAAAAAAAAAAAAAAAAAAAAAA', $stored->store->value);
        self::assertSame('01JBBBBBBBBBBBBBBBBBBBBBBB', $stored->modelId->value);
        // The text the operator wrote, byte for byte: OpenFGA reads `{}` and `[]` apart.
        self::assertSame(DecisionEngineContract::MODEL, $stored->model->json);
        self::assertSame(
            ['documents-backend', 'documents-jobs'],
            array_map(static fn (ClientId $client): string => $client->value, $stored->clients),
        );
        self::assertTrue($stored->denialReasons);

        $this->resourceServers()->save($api->withAuthorization($settings->disabled()));
        $disabled = $this->resourceServers()->find($api->id);
        self::assertFalse($disabled?->authorizes());
        self::assertSame('01JAAAAAAAAAAAAAAAAAAAAAAA', $disabled?->authorization?->store->value);

        $this->resourceServers()->save($api->withoutAuthorization());
        self::assertNull($this->resourceServers()->find($api->id)?->authorization);
    }

    #[Test]
    public function theApisWithAStoreAreListedSwitchedOnOrOff(): void
    {
        $settings = AuthorizationSettings::of(
            true,
            StoreId::fromString('01JAAAAAAAAAAAAAAAAAAAAAAA'),
            AuthorizationModelId::fromString('01JBBBBBBBBBBBBBBBBBBBBBBB'),
            AuthorizationModel::fromJson(DecisionEngineContract::MODEL),
            [],
            false,
        );
        $on = $this->anApi('https://documents.example/api/', []);
        $off = $this->anApi('https://invoices.example/api/', []);
        $never = $this->anApi('https://reports.example/api/', []);
        $this->resourceServers()->save($on->withAuthorization($settings));
        $this->resourceServers()->save($off->withAuthorization($settings->disabled()));
        $this->resourceServers()->save($never);

        $listed = array_map(
            static fn (ResourceServer $api): string => $api->identifier->value,
            $this->resourceServers()->withAuthorization(),
        );
        sort($listed);

        self::assertSame(['https://documents.example/api/', 'https://invoices.example/api/'], $listed);
        self::assertSame(
            '01JAAAAAAAAAAAAAAAAAAAAAAA',
            $this->resourceServers()->withAuthorization()[0]->authorization?->store->value,
        );
    }

    #[Test]
    public function aClientSpeaksForOneApiAtMost(): void
    {
        $client = $this->aClient('shared-backend');
        $settings = AuthorizationSettings::of(
            true,
            StoreId::fromString('01JAAAAAAAAAAAAAAAAAAAAAAA'),
            AuthorizationModelId::fromString('01JBBBBBBBBBBBBBBBBBBBBBBB'),
            AuthorizationModel::fromJson(DecisionEngineContract::MODEL),
            [$client],
            false,
        );
        $first = $this->anApi('https://documents.example/api/', []);
        $second = $this->anApi('https://invoices.example/api/', []);
        $this->resourceServers()->save($first->withAuthorization($settings));
        $this->resourceServers()->save($second);

        try {
            $this->resourceServers()->save($second->withAuthorization($settings));
            self::fail('A client spoke for two APIs.');
        } catch (AlreadyExists) {
            self::assertNull($this->resourceServers()->find($second->id)?->authorization);
        }

        // Saving the first again, speaking for it still, is no conflict.
        $this->resourceServers()->save($first->withAuthorization($settings->disabled()));
        self::assertTrue($this->resourceServers()->find($first->id)?->authorization?->speaksFor($client));
        // And the client is found speaking for it, on or off; another for none.
        self::assertSame($first->id->value, $this->resourceServers()->spokenForBy($client)?->id->value);
        self::assertNull($this->resourceServers()->spokenForBy(ClientId::fromString('nobody')));
    }

    #[Test]
    public function identifiersAreMatchedExactly(): void
    {
        $this->resourceServers()->save($this->anApi('https://invoices.example/api/', []));

        foreach (['https://invoices.example/api', 'HTTPS://invoices.example/api/'] as $near) {
            self::assertNull($this->resourceServers()->findByIdentifier(Audience::fromString($near)));
        }
    }

    #[Test]
    public function savingAgainReplacesTheNameAndThePermissions(): void
    {
        $api = $this->anApi('https://invoices.example/api/', ['a', 'b']);
        $this->resourceServers()->save($api);

        $this->resourceServers()->save(ResourceServer::register(
            $api->id,
            $api->identifier,
            'Billing',
            [Permission::of('b'), Permission::of('c')],
            $api->createdAt,
        ));

        $stored = $this->resourceServers()->find($api->id);
        self::assertSame('Billing', $stored?->name);
        self::assertSame('b c', $stored?->permissionScopes()->toString());
    }

    #[Test]
    public function anUnknownApiIsNull(): void
    {
        self::assertNull($this->resourceServers()->find(ResourceServerId::fromString('rs_0000000000000000')));
        self::assertNull($this->resourceServers()->findByIdentifier(Audience::fromString('https://nowhere.example/')));
    }

    #[Test]
    public function aGrantIsFoundForItsClientAndApiAndSavingAgainReplacesIt(): void
    {
        $client = $this->aClient('m2m');
        $api = $this->anApi('https://invoices.example/api/', ['a', 'b', 'c']);
        $other = $this->anApi('https://other.example/api/', ['a']);
        $this->resourceServers()->save($api);
        $this->resourceServers()->save($other);

        $at = new DateTimeImmutable('2026-01-15T10:00:00Z');
        $this->clientGrants()->save(ClientGrant::grant($client, $api, ScopeSet::fromString('a b'), $at));
        self::assertSame('a b', $this->machineGrant($client, $api)?->scopes->toString());
        self::assertNull($this->machineGrant($client, $other));

        $this->clientGrants()->save(
            ClientGrant::grant($client, $api, ScopeSet::fromString('c'), $at->modify('+1 day')),
        );

        $stored = $this->machineGrant($client, $api);
        self::assertSame('c', $stored?->scopes->toString());
        self::assertEquals($at, $stored?->createdAt);
        self::assertEquals($at->modify('+1 day'), $stored?->updatedAt, 'A replacement moves the last write.');
    }

    #[Test]
    public function aClientsGrantsAndAnApisArePagedOldestFirst(): void
    {
        $first = $this->aClient('m2m-first');
        $second = $this->aClient('m2m-second');
        $invoices = $this->anApi('https://invoices.example/api/', ['a']);
        $reports = $this->anApi('https://reports.example/api/', ['a']);
        $this->resourceServers()->save($invoices);
        $this->resourceServers()->save($reports);
        $at = new DateTimeImmutable('2026-01-15T10:00:00Z');
        $this->clientGrants()->save(ClientGrant::grant($first, $reports, ScopeSet::fromString('a'), $at));
        $this->clientGrants()->save(
            ClientGrant::grant($first, $invoices, ScopeSet::fromString('a'), $at->modify('+1 hour')),
        );
        $this->clientGrants()->save(ClientGrant::grant($second, $reports, ScopeSet::empty(), $at));

        $machine = SubjectType::Client;
        $ofFirst = $this->clientGrants()->forClient($first, $machine, PageRequest::of());
        $onReports = $this->clientGrants()->forResourceServer($reports->id, $machine, PageRequest::of());
        $secondPage = $this->clientGrants()->forResourceServer($reports->id, $machine, PageRequest::of(2, 1));

        self::assertSame(2, $ofFirst->total);
        self::assertSame(
            [$reports->id->value, $invoices->id->value],
            array_map(static fn (ClientGrant $grant): string => $grant->resourceServerId->value, $ofFirst->items),
        );
        self::assertSame(2, $onReports->total);
        self::assertSame(
            ['m2m-first', 'm2m-second'],
            array_map(static fn (ClientGrant $grant): string => $grant->clientId->value, $onReports->items),
            'Granted at the same instant: the client breaks the tie.',
        );
        self::assertCount(1, $secondPage->items);
        self::assertSame('m2m-second', $secondPage->items[0]->clientId->value);
        $none = $this->clientGrants()->forClient($this->aClient('m2m-none'), $machine, PageRequest::of());
        self::assertSame(0, $none->total);
    }

    #[Test]
    public function aRemovedGrantIsGoneAndRemovingItAgainSaysSo(): void
    {
        $client = $this->aClient('m2m');
        $api = $this->anApi('https://invoices.example/api/', ['a']);
        $other = $this->anApi('https://other.example/api/', ['a']);
        $this->resourceServers()->save($api);
        $this->resourceServers()->save($other);
        $at = new DateTimeImmutable('2026-01-15T10:00:00Z');
        $this->clientGrants()->save(ClientGrant::grant($client, $api, ScopeSet::fromString('a'), $at));
        $this->clientGrants()->save(ClientGrant::grant($client, $other, ScopeSet::fromString('a'), $at));

        self::assertTrue($this->clientGrants()->remove($client, $api->id, SubjectType::Client));
        self::assertFalse($this->clientGrants()->remove($client, $api->id, SubjectType::Client));
        self::assertNull($this->machineGrant($client, $api));
        self::assertNotNull($this->machineGrant($client, $other), 'Its grant elsewhere stays.');
    }

    #[Test]
    public function aGrantMayHoldNothing(): void
    {
        $client = $this->aClient('m2m');
        $api = $this->anApi('https://invoices.example/api/', ['a']);
        $this->resourceServers()->save($api);

        $this->clientGrants()->save(
            ClientGrant::grant($client, $api, ScopeSet::empty(), new DateTimeImmutable('2026-01-15T10:00:00Z')),
        );

        self::assertTrue($this->machineGrant($client, $api)?->scopes->isEmpty());
    }

    #[Test]
    public function aClientsGrantForPeopleAndItsOwnAreKeptApartEverywhere(): void
    {
        $client = $this->aClient('both');
        $api = $this->anApi('https://invoices.example/api/', ['a', 'b']);
        $this->resourceServers()->save($api);
        $at = new DateTimeImmutable('2026-01-15T10:00:00Z');
        $this->clientGrants()->save(ClientGrant::grant($client, $api, ScopeSet::fromString('a'), $at));
        $this->clientGrants()->save(
            ClientGrant::grant($client, $api, ScopeSet::fromString('b'), $at, SubjectType::User),
        );

        self::assertSame('a', $this->machineGrant($client, $api)?->scopes->toString());
        $forPeople = $this->clientGrants()->find($client, $api->id, SubjectType::User);
        self::assertSame('b', $forPeople?->scopes->toString());
        self::assertSame(SubjectType::User, $forPeople?->subject);
        self::assertSame(1, $this->clientGrants()->forClient($client, SubjectType::Client, PageRequest::of())->total);
        $onApi = $this->clientGrants()->forResourceServer($api->id, SubjectType::User, PageRequest::of());
        self::assertCount(1, $onApi->items);
        self::assertSame('b', $onApi->items[0]->scopes->toString());

        self::assertTrue($this->clientGrants()->remove($client, $api->id, SubjectType::User));
        self::assertNull($this->clientGrants()->find($client, $api->id, SubjectType::User));
        self::assertSame('a', $this->machineGrant($client, $api)?->scopes->toString(), 'Its own grant stays.');
    }

    #[Test]
    public function anApiKeepsItsUserAccessPolicy(): void
    {
        $api = $this->anApi('https://invoices.example/api/', ['a']);
        $this->resourceServers()->save($api);
        self::assertSame(UserAccess::All, $this->resourceServers()->find($api->id)?->userAccess, 'All, by default.');

        $this->resourceServers()->save($api->withUserAccess(UserAccess::Granted));

        self::assertSame(UserAccess::Granted, $this->resourceServers()->find($api->id)?->userAccess);
        self::assertSame(
            UserAccess::Granted,
            $this->resourceServers()->find($api->id)?->renamed('Invoices')->userAccess,
            'Every other change keeps it.',
        );
    }

    private function machineGrant(ClientId $client, ResourceServer $api): ?ClientGrant
    {
        return $this->clientGrants()->find($client, $api->id, SubjectType::Client);
    }

    #[Test]
    public function anIdentifierAlreadyRegisteredIsRefusedAsSuch(): void
    {
        $this->resourceServers()->save($this->anApi('https://invoices.example/api/', []));

        $this->expectException(AlreadyExists::class);

        $this->resourceServers()->save(ResourceServer::register(
            ResourceServerId::fromString('rs_zzzzzzzzzzzzzzzz'),
            Audience::fromString('https://invoices.example/api/'),
            'Duplicate',
            [],
            new DateTimeImmutable('2026-01-15T10:00:00Z'),
        ));
    }

    #[Test]
    public function aSystemApiIsReadBackAsOne(): void
    {
        $api = $this->anApi('https://management.example/api/v1/', ['read:users']);
        $this->resourceServers()->save($api->asSystem('Management', $api->permissions));

        self::assertTrue($this->resourceServers()->find($api->id)?->isSystem);
        self::assertTrue($this->resourceServers()->find($api->id)?->enforcePolicies);
        self::assertTrue($this->resourceServers()->page(PageRequest::of())->items[0]->isSystem);
    }

    #[Test]
    public function whetherAnApiEnforcesRolesIsKept(): void
    {
        $api = $this->anApi('https://invoices.example/api/', ['a']);
        $this->resourceServers()->save($api);
        self::assertFalse($this->resourceServers()->find($api->id)?->enforcePolicies);

        $this->resourceServers()->save($api->enforcingPolicies(true));

        self::assertTrue($this->resourceServers()->find($api->id)?->enforcePolicies);
    }

    #[Test]
    public function apisArePagedAndSearchedByIdentifierAndName(): void
    {
        $this->resourceServers()->save($this->anApi('https://invoices.example/api/', ['a']));
        $this->resourceServers()->save($this->anApi('https://reports.example/api/', ['b']));

        $all = $this->resourceServers()->page(PageRequest::of());
        self::assertSame(2, $all->total);
        self::assertSame(1, $this->resourceServers()->page(PageRequest::of(search: 'REPORTS'))->total);
        self::assertSame(2, $this->resourceServers()->page(PageRequest::of(search: 'invoices'))->total);
        self::assertSame(['a'], $this->resourceServers()->page(
            PageRequest::of(search: 'invoices.example'),
        )->items[0]->permissionScopes()->toList());
    }

    #[Test]
    public function aDeletedApiTakesItsGrantsWithIt(): void
    {
        $client = $this->aClient('m2m');
        $api = $this->anApi('https://invoices.example/api/', ['a']);
        $this->resourceServers()->save($api);
        $this->clientGrants()->save(
            ClientGrant::grant($client, $api, ScopeSet::fromString('a'), new DateTimeImmutable()),
        );

        $this->resourceServers()->delete($api->id);

        self::assertNull($this->resourceServers()->find($api->id));
        self::assertNull($this->clientGrants()->find($client, $api->id, SubjectType::Client));
    }

    /**
     * @param list<string> $permissions
     */
    private function anApi(string $identifier, array $permissions): ResourceServer
    {
        return ResourceServer::register(
            ResourceServerId::fromString('rs_' . substr(hash('sha256', $identifier), 0, 16)),
            Audience::fromString($identifier),
            'Invoices',
            array_map(static fn (string $value): Permission => Permission::of($value, 'Read ' . $value), $permissions),
            new DateTimeImmutable('2026-01-15T10:00:00Z'),
        );
    }
}
