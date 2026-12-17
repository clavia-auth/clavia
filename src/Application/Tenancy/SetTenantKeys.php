<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Application\Management\Conflict;
use Clavia\Application\Management\NotFound;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\KeyReferenceCheck;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Tenancy\Event\TenantKeysChanged;
use Clavia\Domain\Tenancy\KeyReferences;
use Clavia\Domain\Tenancy\KeyUsage;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantKeyReferenceRepository;
use Clavia\Domain\Tenancy\TenantKeyReferences;
use Clavia\Domain\Tenancy\TenantRepository;

/**
 * `PUT /api/v1/tenants/{tenant_id}/keys` (docs/design/multi-tenancy-organisations.md §5.5): the keys a tenant other
 * than the system one keeps at the instance's provider, by usage, from the system tenant's scope alone. A usage
 * named replaces that usage's references (active, next, retired: a rotation is the operator's, moving them); one left
 * out is unchanged. Once a usage's keys are at the provider, they stay there: the tenant's own rows of that usage are
 * no longer used, and this server makes, rotates and revokes none of them (`KeyCustody`).
 *
 * In order: the system tenant's scope (`SystemTenantRequired`); the tenant, not the system one, whose keys are its
 * settings (`409`); a provider for each usage named (`409`); no reference the system tenant's settings name (`409`);
 * the references as the domain takes them (`422`); each reference not already the tenant's checked at the provider
 * (`422` at its member); no key named twice among the tenant's (`422`) nor one of the system tenant's (`409`); then
 * all of them saved and announced in one transaction, a reference or a key another tenant holds refused (`409`).
 *
 * A key is compared by its public half's RFC 7638 thumbprint, never by its reference: a provider takes several
 * spellings of one key (AWS a key's id or its ARN), and a second spelling must not hand a tenant a key that is
 * another's.
 */
final readonly class SetTenantKeys
{
    public function __construct(
        private TenantRepository $tenants,
        private TenantKeyReferenceRepository $keys,
        private KeyReferenceCheck $check,
        private ProviderKeySettings $settings,
        private TenantScope $scope,
        private TransactionManager $transactions,
        private DomainEvents $events,
    ) {
    }

    /**
     * @param array<string, KeyReferences> $requested By {@see KeyUsage} value: the usages to replace.
     *
     * @throws SystemTenantRequired
     * @throws NotFound
     * @throws Conflict
     * @throws InvalidValue
     * @throws KeyReferenceRefused
     * @throws AlreadyExists When a reference is another tenant's.
     */
    public function __invoke(TenantId $id, array $requested): TenantKeyReferences
    {
        if (! $this->scope->current()->isSystem()) {
            throw new SystemTenantRequired();
        }
        $tenant = $this->tenants->find($id) ?? throw NotFound::of('tenant');
        if ($tenant->identity()->isSystem()) {
            throw new Conflict('The system tenant\'s keys are named by the settings.');
        }
        $current = $this->keys->of($id);
        $wanted = $current;
        $changed = [];
        foreach (KeyUsage::cases() as $usage) {
            $references = $requested[$usage->value] ?? null;
            if ($references === null) {
                continue;
            }
            if (! ($usage->isSaml() ? $this->settings->samlAtProvider : $this->settings->signingAtProvider)) {
                throw new Conflict($usage->isSaml()
                    ? 'No provider keeps SAML keys on this server: CLAVIA_SAML_KEY_BACKEND keeps them in its database.'
                    : 'No provider keeps signing or encryption keys on this server: CLAVIA_SIGNING_BACKEND keeps them '
                        . 'in its database.');
            }
            $system = array_merge(...array_values($this->settings->systemReferences));
            if (array_intersect($references->all(), $system) !== []) {
                throw new Conflict('A key reference names one of the system tenant\'s keys.');
            }
            $wanted = $wanted->with($usage, $references);
            if ($current->for($usage)?->equals($references) !== true) {
                $changed[] = $usage;
            }
        }
        $wanted->assertTheSamlPair();
        if ($changed === []) {
            return $current;
        }
        $thumbprints = $this->keys->thumbprints($id);
        foreach ($changed as $usage) {
            $thumbprints += $this->checkNew($usage, $wanted->for($usage), $thumbprints);
        }
        $this->refuseAKeyNamedTwice($wanted, $thumbprints);

        $this->transactions->transactional(function () use ($id, $wanted, $changed, $thumbprints): void {
            foreach ($changed as $usage) {
                $references = $wanted->for($usage);
                assert($references !== null);
                $this->keys->replace($id, $usage, $references, $thumbprints);
            }
            $this->events->dispatch(new TenantKeysChanged($id, $changed));
        });

        return $wanted;
    }

    /**
     * Each reference the tenant does not hold yet, checked at the provider, and the key it names: one it holds already
     * worked when it was saved, and its key is known.
     *
     * @param array<string, string> $held The thumbprints of the keys the tenant holds, by reference.
     *
     * @return array<string, string> The new references' thumbprints, by reference.
     *
     * @throws KeyReferenceRefused
     */
    private function checkNew(KeyUsage $usage, ?KeyReferences $references, array $held): array
    {
        if ($references === null) {
            return [];
        }
        $members = ['active' => $references->active];
        if ($references->next !== null) {
            $members['next'] = $references->next;
        }
        foreach ($references->retired as $index => $reference) {
            $members['retired/' . $index] = $reference;
        }
        $found = [];
        foreach ($members as $member => $reference) {
            if (isset($held[$reference])) {
                continue;
            }
            $checked = $this->check->check($usage, $reference);
            if ($checked->thumbprint === null) {
                throw new KeyReferenceRefused($usage, $member, (string) $checked->refusal);
            }
            $found[$reference] = $checked->thumbprint;
        }

        return $found;
    }

    /**
     * No key named twice among the tenant's, under two spellings or two usages, and none of the system tenant's, which
     * its settings name: compared by thumbprint. The system tenant's keys are read at the provider for it (their
     * public halves are cached); one that cannot be read refuses the change, rather than let a key through unchecked.
     *
     * @param array<string, string> $thumbprints By reference: every reference of `$wanted`.
     *
     * @throws InvalidValue
     * @throws Conflict
     */
    private function refuseAKeyNamedTwice(TenantKeyReferences $wanted, array $thumbprints): void
    {
        $keys = array_map(
            static fn (string $reference): string => $thumbprints[$reference] ?? '',
            $wanted->references(),
        );
        if (count(array_unique($keys)) !== count($keys)) {
            throw new InvalidValue('Two references name one key: a key is one usage\'s.');
        }
        foreach ($this->settings->systemReferences as $usage => $references) {
            $kind = KeyUsage::from($usage);
            if (! ($kind->isSaml() ? $this->settings->samlAtProvider : $this->settings->signingAtProvider)) {
                continue;
            }
            foreach ($references as $reference) {
                $system = $this->check->thumbprint($kind, $reference)
                    ?? throw new Conflict('The system tenant\'s keys cannot be read at the provider now: try again.');
                if (in_array($system, $keys, true)) {
                    throw new Conflict('A key reference names one of the system tenant\'s keys.');
                }
            }
        }
    }
}
