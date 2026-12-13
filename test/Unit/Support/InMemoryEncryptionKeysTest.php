<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Support;

use Clavia\Application\Port\EncryptionKeys;
use Clavia\Application\Port\EncryptionKeyStore;
use ClaviaTest\Support\Contract\EncryptionBackendContract;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryEncryptionKeys;
use PHPUnit\Framework\TestCase;

/** The double keeps the encryption backend's contract, so a use case tested with it meets the real one. */
final class InMemoryEncryptionKeysTest extends TestCase
{
    use EncryptionBackendContract;

    private FrozenClock $clock;
    private InMemoryEncryptionKeys $keys;

    #[\Override]
    protected function setUp(): void
    {
        $this->clock = new FrozenClock();
        $this->keys = new InMemoryEncryptionKeys($this->clock);
    }

    #[\Override]
    protected function store(): EncryptionKeyStore
    {
        return $this->keys;
    }

    #[\Override]
    protected function keys(): EncryptionKeys
    {
        return $this->keys;
    }

    #[\Override]
    protected function clock(): FrozenClock
    {
        return $this->clock;
    }

    #[\Override]
    protected function transactional(callable $work): mixed
    {
        return $work();
    }
}
