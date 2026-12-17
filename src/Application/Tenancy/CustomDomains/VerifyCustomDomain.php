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
use Clavia\Application\Management\NotFound;
use Clavia\Application\Port\DnsTxtRecords;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Tenancy\CustomDomain;
use Clavia\Domain\Tenancy\CustomDomainId;
use Clavia\Domain\Tenancy\CustomDomainRepository;
use Clavia\Domain\Tenancy\Event\CustomDomainVerified;

/**
 * `POST /api/v1/custom-domains/{custom_domain_id}/verify` (docs/design/multi-tenancy-organisations.md §5.4,
 * step 2): look for the domain's `TXT` record now. Found holding its challenge, the domain is verified, whatever
 * it was (pending, failing or lapsed), and serves the tenant from then on; not found, nothing changes and the
 * answer is `409`. DNS is asked with no row locked; the domain is then read again, locked, and saved.
 */
final readonly class VerifyCustomDomain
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

    /**
     * @throws NotFound
     * @throws Conflict              When custom domains are off.
     * @throws CustomDomainNotProven When the record holding the challenge is not found.
     * @throws AlreadyExists         When another tenant's domain of that name serves.
     */
    public function __invoke(CustomDomainId $id): CustomDomain
    {
        if (! $this->settings->on) {
            throw new Conflict('Custom domains are off on this server.');
        }
        $domain = $this->domains->find($id) ?? throw new NotFound('No such custom domain.');
        if (! $domain->isProvenBy($this->dns->at($domain->recordName()))) {
            throw new CustomDomainNotProven(
                'No TXT record at the name this domain gave holds its challenge: publish it, then ask again.',
            );
        }

        return $this->transactions->transactional(function () use ($id): CustomDomain {
            $domain = $this->domains->lockForChange($id) ?? throw new NotFound('No such custom domain.');
            $verified = $domain->verified($this->clock->now());
            $this->domains->save($verified);
            if (! $domain->serves()) {
                $this->events->dispatch(new CustomDomainVerified($verified));
            }

            return $verified;
        });
    }
}
