<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Authentication;

use Clavia\Domain\Identity\UserId;

/**
 * An authorization request waiting for the person to choose the organisation it is for
 * (docs/design/multi-tenancy-organisations.md §5.1, step 3): its application requires one, and the request named
 * none.
 *
 * The request is held as a pushed request (RFC 9126), its parameters never in a URL; the choice is written into it
 * under the same handle, which the browser has not seen, and the authorization endpoint then decides it again as a
 * request naming that organisation, the membership checked there.
 */
final readonly class OrganizationChoice
{
    /**
     * @param UserId           $for           The person who signed in for it: only they choose, from their own
     *                                        organisations.
     * @param non-empty-string $pushedRequest The handle the request is held under, as `/oauth2/par` would hold it.
     */
    public function __construct(
        public UserId $for,
        #[\SensitiveParameter] public string $pushedRequest,
    ) {
    }
}
