<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Secondary\Signing\Remote;

use Clavia\Adapter\Secondary\Signing\Remote\AwsKmsDecryptionKey;
use Clavia\Adapter\Secondary\Signing\Remote\RemoteDecryptionKey;
use ClaviaTest\Support\Contract\RemoteEncryptionKeysContract;
use ClaviaTest\Support\Fake\FakeKms;
use ClaviaTest\Support\Fake\LocalHsm;
use PHPUnit\Framework\TestCase;

/** Encryption keys in AWS KMS, over its mocked transport: ENCRYPT_DECRYPT keys, `RSAES_OAEP_SHA_256`. */
final class AwsKmsEncryptionKeysTest extends TestCase
{
    use RemoteEncryptionKeysContract;

    /** @var array<int, FakeKms> */
    private array $kms = [];

    #[\Override]
    protected function decryptionKey(int $index): RemoteDecryptionKey
    {
        if (! isset($this->kms[$index])) {
            $this->kms[$index] = new FakeKms(new LocalHsm($index));
            $this->kms[$index]->keyUsage = 'ENCRYPT_DECRYPT';
        }

        return new AwsKmsDecryptionKey(
            $this->kms[$index]->client(),
            sprintf('arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-12345678900%d', $index),
        );
    }

    #[\Override]
    protected function providerCalls(): int
    {
        return array_sum(array_map(static fn (FakeKms $kms): int => count($kms->commands), $this->kms));
    }
}
