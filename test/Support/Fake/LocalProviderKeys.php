<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Adapter\Secondary\Signing\Remote\RemoteDecryptionKey;
use Clavia\Adapter\Secondary\Signing\Remote\RemoteKeyFactory;
use Clavia\Adapter\Secondary\Signing\Remote\RemoteSigningKey;

/**
 * A provider whose keys are the test keys (`local:<n>`): what a tenant's references are built into, in a test, as the
 * composition root builds AWS's, Google's or Azure's.
 */
final class LocalProviderKeys implements RemoteKeyFactory
{
    #[\Override]
    public function signingKey(string $reference): RemoteSigningKey
    {
        return new LocalSigningKey($reference);
    }

    #[\Override]
    public function decryptionKey(string $reference): RemoteDecryptionKey
    {
        return new LocalDecryptionKey($reference);
    }
}
