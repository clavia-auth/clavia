<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy\CustomDomains;

use Clavia\Application\Management\NotFound;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Tenancy\CustomDomainId;
use Clavia\Domain\Tenancy\CustomDomainRepository;
use Clavia\Domain\Tenancy\Event\CustomDomainDeleted;

/**
 * `DELETE /api/v1/custom-domains/{custom_domain_id}`: the domain stops serving at once. What was issued on it
 * stays the tenant's (a token names its issuer, never the domain's row), but no request reaches that issuer.
 */
final readonly class DeleteCustomDomain
{
    public function __construct(
        private CustomDomainRepository $domains,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /** @throws NotFound */
    public function __invoke(CustomDomainId $id): void
    {
        $this->transactions->transactional(function () use ($id): void {
            $domain = $this->domains->lockForChange($id) ?? throw new NotFound('No such custom domain.');
            $this->domains->delete($id);
            $this->events->dispatch(new CustomDomainDeleted($domain));
        });
    }
}
