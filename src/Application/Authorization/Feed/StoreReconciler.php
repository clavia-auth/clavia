<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authorization\Feed;

use Clavia\Application\Port\DecisionEngine;
use Clavia\Application\Port\DecisionEngineFailed;
use Clavia\Application\Port\StoreHeld;
use Clavia\Application\Port\StoreHold;
use Clavia\Domain\Authorization\AuthorizationSettings;
use Clavia\Domain\Authorization\FeedSubject;
use Clavia\Domain\Authorization\FeedSubjectKind;
use Clavia\Domain\Authorization\ObjectRef;
use Clavia\Domain\Authorization\ObjectType;
use Clavia\Domain\Authorization\Relation;
use Clavia\Domain\Authorization\ReservedType;
use Clavia\Domain\Authorization\SubjectRef;
use Clavia\Domain\Authorization\Tuple;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationRepository;
use Clavia\Domain\Rbac\Role;
use Clavia\Domain\Rbac\RoleId;
use Clavia\Domain\Rbac\RoleRepository;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\PageRequest;

/**
 * Brings one subject into step in one API's store (docs/design/fine-grained-authorization.md §5.4),
 * from Clavia as it is now: what the store holds of it is read, what Clavia says it should hold is
 * worked out, and only the difference is written. Run twice, the second run writes nothing.
 *
 * What Clavia writes is membership alone: of a role, `role:<id>#member@user:<id>`, only in the stores of the APIs the
 * role holds a permission on; of an organisation, `organization:<id>#member@user:<id>`, in the store of every API
 * whose model declares the type (docs/design/multi-tenancy-organisations.md §2: Clavia says who belongs, the model
 * what belonging means). A role given within an organisation is no membership of the role there, and is not
 * written. A person or an application that no longer exists loses
 * every relationship naming them in the store, those the API wrote included, so a reused id could
 * never inherit them.
 *
 * One process at a time brings a store into step ({@see StoreHold}), and reads the API and Clavia while it holds
 * it. Two at once could each read Clavia before the other writes: one reconciling a role while another reconciles
 * a person just taken out of it would read the role's members before the change, the store after the other's
 * deletion, and write the membership back. Held, each reads after every reconciliation before it wrote, so the
 * last one to touch a relationship read Clavia after the last change to it.
 */
final readonly class StoreReconciler
{
    private const string MEMBER = 'member';

    /** Holders read at once from a role: the largest page. */
    private const int HOLDERS_PER_PAGE = PageRequest::MAX_PER_PAGE;

    public function __construct(
        private StoreHold $hold,
        private ResourceServerRepository $resourceServers,
        private DecisionEngine $engine,
        private RoleRepository $roles,
        private UserRepository $users,
        private ClientRepository $clients,
        private OrganizationRepository $organizations,
    ) {
    }

    /**
     * @param non-negative-int $waitSeconds How long to wait for another process holding the store.
     *
     * @throws DecisionEngineFailed When the engine gives no answer, or refuses a write.
     * @throws StoreHeld When another process holds the store past the wait: nothing was read or written.
     */
    public function reconcile(ResourceServerId $id, FeedSubject $subject, int $waitSeconds = 0): Reconciled
    {
        // An API gone, or whose authorization was taken away, store and all: nothing left to keep in step.
        $store = $this->resourceServers->find($id)?->authorization?->store;
        if ($store === null) {
            return Reconciled::nothing();
        }

        return $this->hold->exclusively($store, $waitSeconds, function () use ($id, $subject, $store): Reconciled {
            // Read again under the hold: the API as it is now, the store the hold is for.
            $api = $this->resourceServers->find($id);
            $settings = $api?->authorization;
            if ($api === null || $settings === null || ! $settings->store->equals($store)) {
                return Reconciled::nothing();
            }

            return $this->inStep($api, $settings, $subject);
        });
    }

    private function inStep(ResourceServer $api, AuthorizationSettings $settings, FeedSubject $subject): Reconciled
    {
        return match ($subject->kind) {
            FeedSubjectKind::User => $this->user($api, $settings, UserId::fromString($subject->id)),
            FeedSubjectKind::Role => $this->role($api, $settings, RoleId::fromString($subject->id)),
            FeedSubjectKind::Client => $this->client($settings, $subject->id),
            FeedSubjectKind::Organization => $this->organization(
                $settings,
                OrganizationId::fromString($subject->id),
            ),
            FeedSubjectKind::WholeStore => $this->wholeStore($api, $settings),
        };
    }

    /**
     * The roles the person holds there and the organisations they belong to; every relationship naming them once the
     * account is gone.
     */
    private function user(ResourceServer $api, AuthorizationSettings $settings, UserId $id): Reconciled
    {
        $person = SubjectRef::object(self::object(ReservedType::User, $id->value));
        if ($this->users->find($id) === null) {
            return $this->forget($settings, $person);
        }

        $held = [];
        $wanted = [];
        if (self::declares($settings, ReservedType::Role)) {
            array_push(
                $held,
                ...$this->engine->readBySubject($settings->store, $person, self::type(ReservedType::Role)),
            );
            foreach ($this->roles->rolesOf($id) as $role) {
                if (self::reaches($role, $api)) {
                    $wanted[] = self::membership(ReservedType::Role, $role->id->value, $id->value);
                }
            }
        }
        if (self::declares($settings, ReservedType::Organization)) {
            array_push(
                $held,
                ...$this->engine->readBySubject($settings->store, $person, self::type(ReservedType::Organization)),
            );
            foreach ($this->organizations->organizationsOf($id) as $organization) {
                $wanted[] = self::membership(ReservedType::Organization, $organization->id->value, $id->value);
            }
        }

        return $this->apply($settings, $held, $wanted);
    }

    /** The role's members there: none once it is deleted, or holds no permission on the API. */
    private function role(ResourceServer $api, AuthorizationSettings $settings, RoleId $id): Reconciled
    {
        if (! self::declares($settings, ReservedType::Role)) {
            return Reconciled::nothing();
        }
        $role = $this->roles->find($id);

        return $this->apply(
            $settings,
            $this->engine->readByObject($settings->store, self::object(ReservedType::Role, $id->value)),
            $role !== null && self::reaches($role, $api) ? $this->members($role) : [],
        );
    }

    /** Every relationship naming the application, once it is deleted. */
    private function client(AuthorizationSettings $settings, string $id): Reconciled
    {
        try {
            $client = ClientId::fromString($id);
            $application = self::object(ReservedType::Client, $client->value);
        } catch (InvalidValue) {
            // An id OpenFGA's notation cannot carry was never written there.
            return Reconciled::nothing();
        }
        if ($this->clients->find($client) !== null) {
            return Reconciled::nothing();
        }

        return $this->forget($settings, SubjectRef::object($application));
    }

    /** The organisation's members there: none once it is deleted. */
    private function organization(AuthorizationSettings $settings, OrganizationId $id): Reconciled
    {
        if (! self::declares($settings, ReservedType::Organization)) {
            return Reconciled::nothing();
        }
        return $this->apply(
            $settings,
            $this->engine->readByObject($settings->store, self::object(ReservedType::Organization, $id->value)),
            $this->organizations->find($id) === null ? [] : $this->membersOf($id),
        );
    }

    /**
     * Every role and every organisation Clavia knows, one by one: what enabling an API, a new model, or
     * `fga:resync` asks for. One deleted while the feed could not say so is not among them; its own entry,
     * which is never given up, removes its members.
     */
    private function wholeStore(ResourceServer $api, AuthorizationSettings $settings): Reconciled
    {
        $done = Reconciled::nothing();
        foreach ($this->roles->all() as $role) {
            $done = $done->and($this->role($api, $settings, $role->id));
        }
        if (self::declares($settings, ReservedType::Organization)) {
            $done = $done->and($this->everyOrganization($settings));
        }

        return $done;
    }

    /** Every relationship the subject is named in, on every type of the model that takes relations. */
    private function forget(AuthorizationSettings $settings, SubjectRef $subject): Reconciled
    {
        $held = [];
        foreach ($settings->model->types as $type) {
            if (ReservedType::of($type)?->isSubjectOnly() === true) {
                continue;
            }
            array_push($held, ...$this->engine->readBySubject($settings->store, $subject, $type));
        }

        return $this->apply($settings, $held, []);
    }

    /**
     * Write what is wanted and not held, delete what is held and not wanted, a hundred at a time.
     *
     * @param list<Tuple> $held
     * @param list<Tuple> $wanted
     */
    private function apply(AuthorizationSettings $settings, array $held, array $wanted): Reconciled
    {
        $heldBy = self::byNotation($held);
        $wantedBy = self::byNotation($wanted);
        $writes = array_values(array_diff_key($wantedBy, $heldBy));
        $deletes = array_values(array_diff_key($heldBy, $wantedBy));

        // Deletions first: a role taken away stops granting before anything is written.
        foreach (array_chunk($deletes, DecisionEngine::MAX_WRITES) as $chunk) {
            $this->engine->write($settings->store, $settings->modelId, [], $chunk);
        }
        foreach (array_chunk($writes, DecisionEngine::MAX_WRITES) as $chunk) {
            $this->engine->write($settings->store, $settings->modelId, $chunk);
        }

        return new Reconciled(count($writes), count($deletes));
    }

    /**
     * @param list<Tuple> $tuples
     *
     * @return array<string, Tuple>
     */
    private static function byNotation(array $tuples): array
    {
        $keyed = [];
        foreach ($tuples as $tuple) {
            $keyed[$tuple->toString()] = $tuple;
        }

        return $keyed;
    }

    /** @return list<Tuple> A membership for each holder of the role. */
    private function members(Role $role): array
    {
        $members = [];
        $page = 1;
        do {
            $holders = $this->roles->holders($role->id, PageRequest::of($page++, self::HOLDERS_PER_PAGE));
            foreach ($holders->items as $user) {
                $members[] = self::membership(ReservedType::Role, $role->id->value, $user->value);
            }
        } while ($holders->items !== [] && count($members) < $holders->total);

        return $members;
    }

    /** Whether the role holds a permission on the API: only then do its members reach its store. */
    private static function reaches(Role $role, ResourceServer $api): bool
    {
        return ! $role->grantsOn($api->id)->isEmpty();
    }

    /**
     * Every organisation's members, against every relationship on the type in the store: whatever Clavia does not
     * vouch for goes, an organisation deleted while the model did not declare the type, or a relationship written
     * before the type was Clavia's, included (docs/design/multi-tenancy-organisations.md §2).
     */
    private function everyOrganization(AuthorizationSettings $settings): Reconciled
    {
        $wanted = [];
        $page = 1;
        $seen = 0;
        do {
            $found = $this->organizations->page(PageRequest::of($page++, self::HOLDERS_PER_PAGE));
            foreach ($found->items as $organization) {
                array_push($wanted, ...$this->membersOf($organization->id));
                ++$seen;
            }
        } while ($found->items !== [] && $seen < $found->total);

        return $this->apply(
            $settings,
            $this->engine->readByType($settings->store, self::type(ReservedType::Organization)),
            $wanted,
        );
    }

    /** @return list<Tuple> A membership for each member of the organisation. */
    private function membersOf(OrganizationId $id): array
    {
        $members = [];
        $page = 1;
        do {
            $found = $this->organizations->members($id, PageRequest::of($page++, self::HOLDERS_PER_PAGE));
            foreach ($found->items as $user) {
                $members[] = self::membership(ReservedType::Organization, $id->value, $user->value);
            }
        } while ($found->items !== [] && count($members) < $found->total);

        return $members;
    }

    /** A model without `role` (or `organization`) takes no membership of one: nothing of it is written there. */
    private static function declares(AuthorizationSettings $settings, ReservedType $type): bool
    {
        return $settings->model->declares(self::type($type));
    }

    private static function type(ReservedType $type): ObjectType
    {
        return ObjectType::fromString($type->value);
    }

    /** `<role or organization>:<id>#member@user:<id>`. */
    private static function membership(ReservedType $group, string $id, string $user): Tuple
    {
        return Tuple::of(
            self::object($group, $id),
            Relation::fromString(self::MEMBER),
            SubjectRef::object(self::object(ReservedType::User, $user)),
        );
    }

    private static function object(ReservedType $type, string $id): ObjectRef
    {
        return ObjectRef::of(ObjectType::fromString($type->value), $id);
    }
}
