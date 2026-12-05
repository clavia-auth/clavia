<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Mfa;

/**
 * The next thing a signed-in person does to meet a request their session falls short of, and
 * the handle the page it happens on answers to: a step-up challenge's, or the login state's that
 * holds the request while a factor is set up.
 */
final readonly class StrongerSignIn
{
    /**
     * @param non-empty-string $handle
     */
    public function __construct(
        public StrongerSignInStep $step,
        #[\SensitiveParameter]
        public string $handle,
    ) {
    }
}
