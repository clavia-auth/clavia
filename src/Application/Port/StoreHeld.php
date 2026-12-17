<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

use RuntimeException;

/** Another process is bringing the store into step ({@see StoreHold}): nothing was done, and it may be asked again. */
final class StoreHeld extends RuntimeException
{
    public function __construct()
    {
        parent::__construct("Another process is bringing this API's store into step.");
    }
}
