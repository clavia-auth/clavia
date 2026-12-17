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
 * Whether a reference names a key of the instance's provider that works for a usage (docs/design/multi-tenancy-
 * organisations.md §2, *What is checked*): in the provider's form, as the settings' references are held at boot (an
 * alias refused); its public key read, and of a type and size this server takes; and for a key that signs, one
 * signature made and verified. A reference is saved only once it is known to work.
 */
interface KeyReferenceCheck
{
    /** @return string|null Why the reference cannot be used, in words that never repeat it; null when it works. */
    public function refusal(KeyUsage $usage, string $reference): ?string;
}
