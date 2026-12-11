<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management;

use RuntimeException;

/**
 * An operation only a person may perform was called with a machine client's own token: writing client
 * grants (docs/design/client-grants.md §2). No scope would help, so it is a refusal of its own rather
 * than `insufficient_scope`.
 */
final class PersonRequired extends RuntimeException
{
    public static function toWriteClientGrants(): self
    {
        return new self(
            'Client grants are written by a person, through an application they signed in to. '
            . "A machine client's own token cannot write them, whatever its scopes.",
        );
    }
}
