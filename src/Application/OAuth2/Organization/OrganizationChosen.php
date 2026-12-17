<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\Organization;

/** The person chose an organisation: the browser goes back to the authorization request, which now names it. */
final readonly class OrganizationChosen
{
    /** @param string $resumeAt A local path: the authorization request, by reference. */
    public function __construct(public string $resumeAt)
    {
    }
}
