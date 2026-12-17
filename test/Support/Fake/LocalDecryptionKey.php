<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Adapter\Secondary\Signing\Remote\InvalidKeyReference;
use Clavia\Adapter\Secondary\Signing\Remote\RemoteDecryptionKey;
use Clavia\Application\Port\DecryptionFailed;
use Clavia\Application\Port\OaepDigest;

/** A provider's decryption key over a test key (`local:<n>`), as {@see LocalSigningKey} is its signing one. */
final readonly class LocalDecryptionKey implements RemoteDecryptionKey
{
    private LocalHsm $hsm;

    /** @var non-empty-string */
    private string $reference;

    public function __construct(string $reference)
    {
        if (preg_match('/^local:([0-9])$/D', $reference, $match) !== 1) {
            throw new InvalidKeyReference('A local key is local:<n>.');
        }
        assert($reference !== '');
        $this->hsm = new LocalHsm((int) $match[1]);
        $this->reference = $reference;
    }

    #[\Override]
    public function reference(): string
    {
        return $this->reference;
    }

    #[\Override]
    public function publicKeyPem(): string
    {
        $pem = $this->hsm->publicPem();
        assert($pem !== '');

        return $pem;
    }

    #[\Override]
    public function decrypt(string $ciphertext, OaepDigest $digest): string
    {
        return $this->hsm->decrypt($ciphertext, $digest->value) ?? throw new DecryptionFailed('Does not decrypt.');
    }
}
