<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use RuntimeException;

/** A member of a request body the domain refused: `422` at `$pointer`. */
final class FieldRefused extends RuntimeException
{
    public function __construct(public readonly string $pointer, string $message)
    {
        parent::__construct($message);
    }
}
