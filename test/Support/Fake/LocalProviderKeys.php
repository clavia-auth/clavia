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
 *
 * Like a real provider, it takes more than one spelling of a key: `other:<n>` is `local:<n>` again, as AWS takes a
 * key's id or its ARN; and an AWS key ARN ending in a digit is that test key, for the settings' references.
 */
final class LocalProviderKeys implements RemoteKeyFactory
{
    #[\Override]
    public function signingKey(string $reference): RemoteSigningKey
    {
        return new LocalSigningKey(self::spelledLocally($reference));
    }

    #[\Override]
    public function decryptionKey(string $reference): RemoteDecryptionKey
    {
        return new LocalDecryptionKey(self::spelledLocally($reference));
    }

    private static function spelledLocally(string $reference): string
    {
        if (preg_match('/^(?:other:|arn:aws:kms:[^ ]+\/[0-9a-f-]*)([0-9])$/D', $reference, $match) === 1) {
            return 'local:' . $match[1];
        }

        return $reference;
    }
}
