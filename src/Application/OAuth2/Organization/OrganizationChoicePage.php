<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\Organization;

use Clavia\Domain\Organization\Organization;

/**
 * What the organisation picker shows (docs/design/multi-tenancy-organisations.md §5.1, step 3): the application that
 * asks, when somebody vetted it, and the organisations the person may choose among, by name.
 */
final readonly class OrganizationChoicePage
{
    /**
     * @param non-empty-string   $loginState    The held request's handle, which the form carries back.
     * @param string|null        $application   The application's name; null for one nobody vetted
     *                                           (docs/design/open-client-registration.md §5.3).
     * @param list<Organization> $organizations The person's organisations, by name; never empty.
     * @param list<string>       $formOrigins   Where the choice may lead the browser: the application's redirect
     *                                           origins, as at consent.
     */
    public function __construct(
        public string $loginState,
        public ?string $application,
        public array $organizations,
        public array $formOrigins,
    ) {
    }
}
