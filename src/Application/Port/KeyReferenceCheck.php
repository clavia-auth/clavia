<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

use Clavia\Domain\Tenancy\KeyUsage;

/**
 * Whether a reference names a key of the instance's provider that works for a usage, and which key it is
 * (docs/design/multi-tenancy-organisations.md §2, *What is checked*): in the provider's form, as the settings'
 * references are held at boot (an alias refused); its public key read, and of a type and size this server takes; and
 * for a key that signs, one signature made and verified. A reference is saved only once it is known to work.
 *
 * A key is known by its public half's RFC 7638 thumbprint, never by its reference: a provider takes several spellings
 * of one key (AWS a key's id or its ARN), and only the key itself says two of them are one.
 */
interface KeyReferenceCheck
{
    /**
     * @return CheckedKey The key's thumbprint, or why the reference cannot be used, in words that never repeat it.
     */
    public function check(KeyUsage $usage, string $reference): CheckedKey;

    /**
     * The thumbprint of the key a reference names, from its public half alone (cached by reference): for the system
     * tenant's keys, which its settings name and no other tenant may. Null when the provider cannot be read.
     */
    public function thumbprint(KeyUsage $usage, string $reference): ?string;
}
