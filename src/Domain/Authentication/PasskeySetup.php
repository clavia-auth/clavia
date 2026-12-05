<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Authentication;

/**
 * Why a held request waits at the page where a passkey is made (docs/design/passkey-policies.md
 * §4, §5.2): recorded on its {@see LoginState}, so the page's wording, and whether it may be
 * skipped, come from the server and never from the URL.
 *
 * - **required**: the request asks for a phishing-resistant sign-in and the person holds no
 *   passkey they can use. There is no way round the page.
 * - **offered**: the person's connection offers passkeys, and they signed in without one (§5.4).
 *   "Not now" goes straight back to the request.
 */
enum PasskeySetup: string
{
    case Required = 'required';
    case Offered = 'offered';
}
