<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap;

use Clavia\Adapter\Secondary\Signing\Remote\InvalidKeyReference;
use Clavia\Adapter\Secondary\Signing\Remote\RemoteDecryptionKey;
use Clavia\Adapter\Secondary\Signing\Remote\RemoteKeyFactory;
use Clavia\Adapter\Secondary\Signing\Remote\RemoteSigningKey;
use Clavia\Configuration\InvalidSettings;

/**
 * The keys of one provider backend, from a reference a row names rather than a setting (docs/design/multi-tenancy-
 * organisations.md §2): held to the provider's form as the settings' references are at boot ({@see
 * RemoteSigningKeys::check()}, an alias refused), then built with the instance's credentials. A refusal never repeats
 * the reference.
 */
final readonly class ProviderKeyFactory implements RemoteKeyFactory
{
    public function __construct(private RemoteSigningKeys $keys, private string $backend)
    {
    }

    #[\Override]
    public function signingKey(string $reference): RemoteSigningKey
    {
        try {
            RemoteSigningKeys::check($this->backend, $reference);

            return $this->keys->keyFor($this->backend, $reference);
        } catch (InvalidSettings $refused) {
            throw self::refused($refused);
        }
    }

    #[\Override]
    public function decryptionKey(string $reference): RemoteDecryptionKey
    {
        try {
            RemoteSigningKeys::check($this->backend, $reference);

            return $this->keys->decryptionKeyFor($this->backend, $reference);
        } catch (InvalidSettings $refused) {
            throw self::refused($refused);
        }
    }

    private static function refused(InvalidSettings $refused): InvalidKeyReference
    {
        return new InvalidKeyReference(
            'The reference is not one this server\'s provider takes: a key version in its own form, never an alias, '
            . 'of a provider that keeps keys of this kind.',
            previous: $refused,
        );
    }
}
