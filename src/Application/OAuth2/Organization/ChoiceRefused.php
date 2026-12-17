<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\Organization;

/** Why a choice of organisation was not taken. */
enum ChoiceRefused
{
    /** The handle holds no choice of this person's: unknown, spent, expired, or somebody else's. */
    case Expired;
    /** The person is not a member of the organisation sent: the page is shown again. */
    case NotAMember;
}
