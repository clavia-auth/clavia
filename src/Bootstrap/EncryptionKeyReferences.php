<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap;

use Clavia\Configuration\InvalidSettings;
use Clavia\Configuration\Settings;

/**
 * The encryption key references (docs/design/encrypted-request-objects.md §3), held to their provider's form when the
 * settings load, as the signing and SAML ones are: each names one immutable key version, never an alias that could be
 * repointed at another key. No provider is called, and `bin/clavia` stops (78) on a bad one.
 */
final class EncryptionKeyReferences
{
    private function __construct()
    {
    }

    /** @throws InvalidSettings */
    public static function check(Settings $settings): void
    {
        $references = [
            $settings->encryptionKeyRef,
            $settings->encryptionNextKeyRef,
            ...$settings->encryptionRetiredKeyRefs,
        ];
        foreach ($references as $reference) {
            if ($reference !== null) {
                RemoteSigningKeys::check($settings->signingBackend, $reference);
            }
        }
    }
}
