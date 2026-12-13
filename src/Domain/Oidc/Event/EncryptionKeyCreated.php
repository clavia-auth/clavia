<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Oidc\Event;

use Clavia\Domain\Oidc\EncryptionKey;
use Clavia\Domain\Shared\DomainEvent;

/** An encryption key was made, active or next (docs/design/encrypted-request-objects.md §5.1). */
final readonly class EncryptionKeyCreated implements DomainEvent
{
    public function __construct(public EncryptionKey $key)
    {
    }
}
