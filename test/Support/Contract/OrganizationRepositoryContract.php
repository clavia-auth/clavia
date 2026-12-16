<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Domain\Identity\User;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationMetadata;
use Clavia\Domain\Organization\OrganizationName;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\PageRequest;
use DateTimeImmutable;
use LogicException;
use PHPUnit\Framework\Attributes\Test;

/**
 * What every {@see OrganizationRepository} does, the foreign keys included: a deleted organisation or account leaves
 * no membership behind, and a name is the tenant's once.
 */
trait OrganizationRepositoryContract
{
    abstract protected function organizations(): OrganizationRepository;

    abstract protected function users(): UserRepository;

    abstract protected function transactional(callable $work): mixed;

    #[Test]
    public function anOrganizationReadsBackAsItWasSaved(): void
    {
        $acme = self::anOrganization(
            'org_ACMEAAAAAAAAAAAA',
            'acme',
            '2026-02-01T10:00:00Z',
            '{"plan":"gold","tier":{"a":1}}',
        );
        $this->organizations()->save($acme);

        $found = $this->organizations()->find($acme->id);
        self::assertNotNull($found);
        self::assertSame('acme', $found->name->value);
        self::assertSame('Acme Corp', $found->displayName);
        self::assertSame('{"plan":"gold","tier":{"a":1}}', $found->metadata->toJson());
        self::assertEquals($acme->createdAt, $found->createdAt);
        $byName = $this->organizations()->findByName(OrganizationName::fromString('acme'));
        self::assertSame($acme->id->value, $byName?->id->value);
        self::assertNull($this->organizations()->find(OrganizationId::fromString('org_NOBODYAAAAAAAAAA')));
    }

    #[Test]
    public function savingAgainReplacesTheNameDisplayNameAndMetadata(): void
    {
        $acme = self::anOrganization('org_ACMEAAAAAAAAAAAA', 'acme', '2026-02-01T10:00:00Z');
        $this->organizations()->save($acme);

        $this->organizations()->save($acme->renamed(OrganizationName::fromString('acme-corp'))
            ->displayedAs('Acme Corporation')->withMetadata(OrganizationMetadata::fromJson('{"plan":"silver"}')));

        $found = $this->organizations()->find($acme->id);
        self::assertSame('acme-corp', $found?->name->value);
        self::assertSame('Acme Corporation', $found?->displayName);
        self::assertSame('{"plan":"silver"}', $found?->metadata->toJson());
        self::assertNull($this->organizations()->findByName(OrganizationName::fromString('acme')));
    }

    #[Test]
    public function aNameIsTheTenantsOnce(): void
    {
        $this->organizations()->save(self::anOrganization('org_ACMEAAAAAAAAAAAA', 'acme', '2026-02-01T10:00:00Z'));

        $this->expectException(AlreadyExists::class);

        $this->organizations()->save(self::anOrganization('org_OTHERAAAAAAAAAAA', 'acme', '2026-02-02T10:00:00Z'));
    }

    #[Test]
    public function anOrganizationIsLockedForAChangeInsideATransactionAlone(): void
    {
        $acme = self::anOrganization('org_ACMEAAAAAAAAAAAA', 'acme', '2026-02-01T10:00:00Z');
        $this->organizations()->save($acme);

        self::assertNotNull(
            $this->transactional(fn (): ?Organization => $this->organizations()->lockForChange($acme->id)),
        );

        $this->expectException(LogicException::class);
        $this->organizations()->lockForChange($acme->id);
    }

    #[Test]
    public function aPageIsNewestFirstAndSearchesTheNameAndTheDisplayName(): void
    {
        $this->organizations()->save(self::anOrganization('org_ACMEAAAAAAAAAAAA', 'acme', '2026-02-01T10:00:00Z'));
        $this->organizations()->save(self::anOrganization('org_GLOBEXAAAAAAAAAA', 'globex', '2026-02-03T10:00:00Z'));
        $this->organizations()->save(self::anOrganization('org_INITECHAAAAAAAAA', 'initech', '2026-02-02T10:00:00Z'));

        $all = $this->organizations()->page(PageRequest::of());
        self::assertSame(3, $all->total);
        self::assertSame(['globex', 'initech', 'acme'], array_map(
            static fn (Organization $organization): string => $organization->name->value,
            $all->items,
        ));
        $found = $this->organizations()->page(PageRequest::of(search: 'GLOBEX CORP'));
        self::assertSame(['globex'], array_map(static fn (Organization $o): string => $o->name->value, $found->items));
    }

    #[Test]
    public function membersJoinOnceAndAreListedMostRecentFirst(): void
    {
        $acme = self::anOrganization('org_ACMEAAAAAAAAAAAA', 'acme', '2026-02-01T10:00:00Z');
        $this->organizations()->save($acme);
        [$ada, $grace] = [$this->aPerson('ada@acme.example'), $this->aPerson('grace@acme.example')];

        $organizations = $this->organizations();
        self::assertTrue($organizations->addMember($acme->id, $ada, new DateTimeImmutable('2026-02-02T10:00:00Z')));
        self::assertTrue($organizations->addMember($acme->id, $grace, new DateTimeImmutable('2026-02-03T10:00:00Z')));
        self::assertFalse($organizations->addMember($acme->id, $ada, new DateTimeImmutable('2026-02-04T10:00:00Z')));

        $members = $this->organizations()->members($acme->id, PageRequest::of());
        self::assertSame(2, $members->total);
        self::assertSame(
            [$grace->value, $ada->value],
            array_map(static fn (UserId $id): string => $id->value, $members->items),
        );
        self::assertTrue($this->organizations()->isMember($acme->id, $ada));
        self::assertSame(['acme'], array_map(
            static fn (Organization $organization): string => $organization->name->value,
            $this->organizations()->organizationsOf($ada),
        ));
    }

    #[Test]
    public function aMemberRemovedIsRemovedOnce(): void
    {
        $acme = self::anOrganization('org_ACMEAAAAAAAAAAAA', 'acme', '2026-02-01T10:00:00Z');
        $this->organizations()->save($acme);
        $ada = $this->aPerson('ada@acme.example');
        $this->organizations()->addMember($acme->id, $ada, new DateTimeImmutable('2026-02-02T10:00:00Z'));

        self::assertTrue($this->organizations()->removeMember($acme->id, $ada));
        self::assertFalse($this->organizations()->removeMember($acme->id, $ada));
        self::assertFalse($this->organizations()->isMember($acme->id, $ada));
        self::assertSame([], $this->organizations()->organizationsOf($ada));
    }

    #[Test]
    public function aPersonBelongsToSeveralAndTheirOrganizationsAreListedByName(): void
    {
        $globex = self::anOrganization('org_GLOBEXAAAAAAAAAA', 'globex', '2026-02-01T10:00:00Z');
        $acme = self::anOrganization('org_ACMEAAAAAAAAAAAA', 'acme', '2026-02-02T10:00:00Z');
        $this->organizations()->save($globex);
        $this->organizations()->save($acme);
        $ada = $this->aPerson('ada@acme.example');
        $this->organizations()->addMember($globex->id, $ada, new DateTimeImmutable('2026-02-03T10:00:00Z'));
        $this->organizations()->addMember($acme->id, $ada, new DateTimeImmutable('2026-02-03T10:00:00Z'));

        self::assertSame(['acme', 'globex'], array_map(
            static fn (Organization $organization): string => $organization->name->value,
            $this->organizations()->organizationsOf($ada),
        ));
    }

    #[Test]
    public function deletingAnOrganizationOrAnAccountTakesTheirMembershipsAlong(): void
    {
        $acme = self::anOrganization('org_ACMEAAAAAAAAAAAA', 'acme', '2026-02-01T10:00:00Z');
        $globex = self::anOrganization('org_GLOBEXAAAAAAAAAA', 'globex', '2026-02-01T11:00:00Z');
        $this->organizations()->save($acme);
        $this->organizations()->save($globex);
        [$ada, $grace] = [$this->aPerson('ada@acme.example'), $this->aPerson('grace@acme.example')];
        foreach ([$ada, $grace] as $person) {
            $this->organizations()->addMember($acme->id, $person, new DateTimeImmutable('2026-02-02T10:00:00Z'));
            $this->organizations()->addMember($globex->id, $person, new DateTimeImmutable('2026-02-02T10:00:00Z'));
        }

        $this->organizations()->delete($acme->id);
        $this->users()->delete($grace);

        self::assertNull($this->organizations()->find($acme->id));
        self::assertSame(0, $this->organizations()->members($acme->id, PageRequest::of())->total);
        self::assertSame([$ada->value], array_map(
            static fn (UserId $id): string => $id->value,
            $this->organizations()->members($globex->id, PageRequest::of())->items,
        ));
        self::assertSame([], $this->organizations()->organizationsOf($grace));
    }

    private static function anOrganization(
        string $id,
        string $name,
        string $createdAt,
        string $metadata = '{}',
    ): Organization {
        return Organization::define(
            OrganizationId::fromString($id),
            OrganizationName::fromString($name),
            ucfirst($name) . ' Corp',
            OrganizationMetadata::fromJson($metadata),
            new DateTimeImmutable($createdAt),
        );
    }

    private function aPerson(string $email): UserId
    {
        $id = UserId::fromString(sprintf('%08x-0000-4000-8000-000000000001', crc32($email)));
        $this->users()->save(User::register($id, $email, null, new DateTimeImmutable('2026-01-15T10:00:00Z')));

        return $id;
    }
}
