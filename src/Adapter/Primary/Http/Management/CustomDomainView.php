<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Application\Tenancy\CustomDomains\CustomDomainSettings;
use Clavia\Domain\Tenancy\CustomDomain;

/**
 * A custom domain as the Management API shows it (`CustomDomain`): its status, the issuer of what is issued on it,
 * the `TXT` record to publish, and the host its `CNAME` is to point at.
 */
final readonly class CustomDomainView
{
    public function __construct(private CurrentHosts $hosts, private CustomDomainSettings $settings)
    {
    }

    /** @return array<string, mixed> */
    public function of(CustomDomain $domain): array
    {
        return [
            'id' => $domain->id->value,
            'domain' => $domain->name->value,
            'status' => $domain->status()->value,
            'issuer' => $this->hosts->hostsFor($domain->name)->issuer,
            'verification' => ['type' => 'TXT', 'name' => $domain->recordName(), 'value' => $domain->challenge],
            'cname_target' => $this->settings->on ? $this->settings->target : null,
            'created_at' => ManagementViews::instant($domain->createdAt),
            'verified_at' => $domain->verifiedAt === null ? null : ManagementViews::instant($domain->verifiedAt),
            'failing_since' => $domain->failingSince === null
                ? null
                : ManagementViews::instant($domain->failingSince),
            'lapsed_at' => $domain->lapsedAt === null ? null : ManagementViews::instant($domain->lapsedAt),
        ];
    }
}
