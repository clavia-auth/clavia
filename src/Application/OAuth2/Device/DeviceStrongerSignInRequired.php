<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\Device;

use Clavia\Application\Authentication\Mfa\StrongerSignIn;

/**
 * The device's application, or its API, asks for a stronger sign-in than the person made
 * (docs/design/mfa-policies.md §5.4, docs/design/passkey-policies.md §5.6). The request stays
 * pending while they give another factor, set one up or make a passkey, and come back to the
 * same code; with no way to, nothing they hold would do.
 */
final readonly class DeviceStrongerSignInRequired
{
    /**
     * @param StrongerSignIn|null $way What they do next, and the handle of the page it happens on; null
     *                                 when the sign-in asked for is out of their reach.
     */
    public function __construct(public ?StrongerSignIn $way)
    {
    }
}
