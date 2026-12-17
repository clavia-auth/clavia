<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy\CustomDomains;

/**
 * What the instance says of custom domains (docs/design/multi-tenancy-organisations.md §3): whether tenants may
 * add them (`CLAVIA_CUSTOM_DOMAINS`), the host their `CNAME` points at (`CLAVIA_CUSTOM_DOMAIN_TARGET`), and the
 * root domain, under which no custom domain may be. Handed to the use cases by their factories, never read by them.
 */
final readonly class CustomDomainSettings
{
    public function __construct(
        public bool $on,
        public ?string $target,
        public string $rootDomain,
    ) {
    }
}
