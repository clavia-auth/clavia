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
use Clavia\Domain\Tenancy\CustomDomain;
use Clavia\Domain\Tenancy\CustomDomainId;
use Clavia\Domain\Tenancy\CustomDomainRepository;

/** `GET /api/v1/custom-domains` and `…/{custom_domain_id}`: the tenant's custom domains, a handful by nature. */
final readonly class ReadCustomDomains
{
    public function __construct(private CustomDomainRepository $domains)
    {
    }

    /** @return list<CustomDomain> By name. */
    public function all(): array
    {
        return $this->domains->all();
    }

    /** @throws NotFound */
    public function one(CustomDomainId $id): CustomDomain
    {
        return $this->domains->find($id) ?? throw new NotFound('No such custom domain.');
    }
}
