<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\Authorize;

/**
 * The application requires an organisation, the request named none, and the person belongs to some: send the
 * browser to choose one, the request held behind a login state (docs/design/multi-tenancy-organisations.md §5.1,
 * step 3).
 */
final readonly class OrganizationChoiceRequired implements AuthorizationOutcome
{
    /**
     * @param non-empty-string $loginState The handle under which the request is held.
     */
    public function __construct(public string $loginState)
    {
    }
}
