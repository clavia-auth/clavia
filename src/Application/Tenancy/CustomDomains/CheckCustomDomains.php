<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy\CustomDomains;

use Clavia\Application\Port\DnsTxtRecords;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Tenancy\CustomDomain;
use Clavia\Domain\Tenancy\CustomDomainRepository;
use Clavia\Domain\Tenancy\Event\CustomDomainLapsed;
use DateTimeImmutable;

/**
 * `domains:check`, daily (docs/design/multi-tenancy-organisations.md §5.4, step 3): the `TXT` record of each
 * domain serving the tenant is looked for again. Found, a failing domain is no longer; missing, the domain starts
 * failing, and once it has failed for {@see CustomDomain::LAPSE_AFTER_DAYS} days it is switched off,
 * {@see CustomDomainLapsed} recorded in the tenant's trail by the system. Each domain is read again, locked, in a
 * transaction of its own after DNS answered, so an operator's verification meanwhile is never saved over.
 */
final readonly class CheckCustomDomains
{
    public function __construct(
        private CustomDomainRepository $domains,
        private DnsTxtRecords $dns,
        private CustomDomainSettings $settings,
        private Clock $clock,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /** @param DateTimeImmutable|null $until The run's deadline, past which the rest wait for the next run. */
    public function __invoke(?DateTimeImmutable $until = null): DomainsChecked
    {
        $checked = DomainsChecked::none();
        if (! $this->settings->on) {
            return $checked;
        }
        foreach ($this->domains->all() as $domain) {
            if ($until !== null && $this->clock->now() >= $until) {
                break;
            }
            if (! $domain->serves()) {
                continue;
            }
            $proven = $domain->isProvenBy($this->dns->at($domain->recordName()));
            $checked = $checked->plus($this->transactions->transactional(
                fn (): DomainsChecked => $this->record($domain, $proven),
            ));
        }

        return $checked;
    }

    /** What the look found, saved on the domain as it is now, unless it no longer serves. */
    private function record(CustomDomain $domain, bool $proven): DomainsChecked
    {
        $now = $this->domains->lockForChange($domain->id);
        if ($now === null || ! $now->serves()) {
            return DomainsChecked::none();
        }
        $after = $now->checked($proven, $this->clock->now());
        if ($after !== $now) {
            $this->domains->save($after);
        }
        if (! $after->serves()) {
            $this->events->dispatch(new CustomDomainLapsed($after));

            return new DomainsChecked(1, 0, 1);
        }

        return new DomainsChecked(1, $after->failingSince === null ? 0 : 1, 0);
    }
}
