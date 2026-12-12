<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Support;

use Clavia\Adapter\Secondary\Signing\X509\SigningKeyCertificateStore;
use ClaviaTest\Support\Contract\SigningKeyCertificateStoreContract;
use ClaviaTest\Support\Fake\InMemorySigningKeyCertificateStore;
use PHPUnit\Framework\TestCase;

final class InMemorySigningKeyCertificateStoreTest extends TestCase
{
    use SigningKeyCertificateStoreContract;

    private InMemorySigningKeyCertificateStore $store;

    #[\Override]
    protected function setUp(): void
    {
        $this->store = new InMemorySigningKeyCertificateStore();
    }

    #[\Override]
    protected function certificateStore(): SigningKeyCertificateStore
    {
        return $this->store;
    }
}
