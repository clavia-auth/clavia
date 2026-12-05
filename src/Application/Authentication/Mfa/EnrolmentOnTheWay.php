<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Mfa;

use Clavia\Domain\Authentication\PasskeySetup;
use Clavia\Domain\Client\ClientId;

/**
 * What the enrolment pages say when a request asking for more than the person holds sent them
 * there (docs/design/mfa-policies.md §5.3, docs/design/passkey-policies.md §5.2): who asks, for
 * what, and where the forms that lead back to the request may end — the application's redirect
 * origins, for the pages' `form-action`.
 */
final readonly class EnrolmentOnTheWay
{
    /**
     * @param non-empty-string  $loginState   The handle of the held request.
     * @param string|null       $application  The application's name, when the request names one.
     * @param list<string>      $formOrigins
     * @param PasskeySetup|null $passkeySetup Why the request waits at the page where a passkey is made;
     *                                        null when it waits at the two-factor settings.
     * @param ClientId|null     $clientId     The application, for a sign-in the person must make again
     *                                        before going on: the login page offers its connections.
     */
    public function __construct(
        public string $loginState,
        public ?string $application,
        public array $formOrigins,
        public ?PasskeySetup $passkeySetup = null,
        public ?ClientId $clientId = null,
    ) {
    }
}
