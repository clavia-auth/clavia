<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Passwordless;

/**
 * What the page answering a pending sign-in shows: the address the proof went to, and
 * where its form may lead — the origins of the application the sign-in is for, which a
 * successful submission redirects on to.
 */
final readonly class PasswordlessPrompt
{
    /**
     * @param non-empty-string $email
     * @param list<string>     $formOrigins
     * @param string|null      $application The name of the application the sign-in is for, when somebody vouched
     *                                      for it and it has one (docs/design/open-client-registration.md §5.3: a
     *                                      name nobody checked is never printed on a sign-in page); null otherwise.
     * @param string|null      $loginState  The login page's handle the sign-in was started from, or null: the code
     *                                      page asks for a link instead with it, so the request is not lost.
     */
    public function __construct(
        public string $email,
        public array $formOrigins,
        public ?string $application = null,
        #[\SensitiveParameter] public ?string $loginState = null,
    ) {
    }
}
