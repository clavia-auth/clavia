<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Identity\Event;

use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Shared\DomainEvent;

/**
 * A person who signed in with a passkey removed their account's password
 * (docs/design/passkey-policies.md §5.5): the account signs in with passkeys only, until a reset
 * link gives it a password again.
 */
final readonly class PasswordRemoved implements DomainEvent
{
    public function __construct(
        public UserId $userId,
    ) {
    }
}
