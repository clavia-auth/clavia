<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

use LogicException;

/**
 * A key store was asked for keys a provider keeps: the system tenant's, on a remote backend
 * ({@see \Clavia\Application\Tenancy\KeyCustody}). An operator who put the keys in a KMS must never end
 * up with keys in PostgreSQL unawares, so nothing is made, read or changed.
 */
final class KeysAtTheProvider extends LogicException
{
}
