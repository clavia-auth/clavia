<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Support;

use Clavia\Application\Port\SigningKeyCertificates;
use ClaviaTest\Support\Contract\SigningKeyCertificatesContract;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemorySigningKeyCertificates;
use ClaviaTest\Support\Fake\InMemorySigningKeys;
use PHPUnit\Framework\TestCase;

final class InMemorySigningKeyCertificatesTest extends TestCase
{
    use SigningKeyCertificatesContract;

    private InMemorySigningKeys $keys;
    private InMemorySigningKeyCertificates $certificates;

    #[\Override]
    protected function setUp(): void
    {
        $this->keys = new InMemorySigningKeys(new FrozenClock());
        $this->certificates = new InMemorySigningKeyCertificates($this->keys);
    }

    #[\Override]
    protected function signingKeys(): InMemorySigningKeys
    {
        return $this->keys;
    }

    #[\Override]
    protected function certificates(): SigningKeyCertificates
    {
        return $this->certificates;
    }
}
