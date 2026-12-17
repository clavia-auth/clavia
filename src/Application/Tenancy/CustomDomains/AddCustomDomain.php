<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy\CustomDomains;

use Clavia\Application\Management\Conflict;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\RandomSource;
use Clavia\Domain\Shared\SecretGenerator;
use Clavia\Domain\Tenancy\CustomDomain;
use Clavia\Domain\Tenancy\CustomDomainId;
use Clavia\Domain\Tenancy\CustomDomainName;
use Clavia\Domain\Tenancy\CustomDomainRepository;
use Clavia\Domain\Tenancy\Event\CustomDomainCreated;

/**
 * `POST /api/v1/custom-domains` (docs/design/multi-tenancy-organisations.md §5.4, step 1): a domain the tenant
 * means to serve its sign-in pages on, pending until its `TXT` record is found. In order: custom domains off is
 * `409`; the root domain or a host under it `422`; a name another tenant's domain serves `409` (DNS publishes it
 * anyway); a name the tenant has, or a tenant holding {@see CustomDomainRepository::MAX_PER_TENANT} already, `409`.
 * Adding holds nothing: a name pending here is free for another tenant to add and prove.
 */
final readonly class AddCustomDomain
{
    public function __construct(
        private CustomDomainRepository $domains,
        private CustomDomainSettings $settings,
        private TenantScope $scope,
        private RandomSource $random,
        private SecretGenerator $secrets,
        private Clock $clock,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /**
     * @throws Conflict            When custom domains are off, another tenant's domain serves the name, or the
     *                             tenant holds as many as it may.
     * @throws CustomDomainRefused When the name is the root domain's or under it.
     * @throws AlreadyExists       When the tenant has a domain of that name.
     */
    public function __invoke(CustomDomainName $name): CustomDomain
    {
        if (! $this->settings->on) {
            throw new Conflict('Custom domains are off on this server.');
        }
        if ($name->isWithin($this->settings->rootDomain)) {
            throw new CustomDomainRefused('A custom domain is outside the domain this server\'s own hosts are under.');
        }
        $served = $this->domains->tenantServedAt($name);
        if ($served !== null && ! $served->equals($this->scope->current()->id)) {
            throw new Conflict('This domain serves another tenant.');
        }
        $domain = CustomDomain::add(
            CustomDomainId::generate($this->random),
            $name,
            $this->secrets,
            $this->clock->now(),
        );

        return $this->transactions->transactional(function () use ($domain): CustomDomain {
            $this->domains->holdTheSet();
            if (count($this->domains->all()) >= CustomDomainRepository::MAX_PER_TENANT) {
                throw new Conflict(sprintf(
                    'A tenant holds at most %d custom domains.',
                    CustomDomainRepository::MAX_PER_TENANT,
                ));
            }
            $this->domains->add($domain);
            $this->events->dispatch(new CustomDomainCreated($domain));

            return $domain;
        });
    }
}
