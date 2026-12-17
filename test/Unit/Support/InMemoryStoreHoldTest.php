<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Support;

use Clavia\Application\Port\StoreHold;
use ClaviaTest\Support\Contract\StoreHoldContract;
use ClaviaTest\Support\Fake\InMemoryStoreHold;
use PHPUnit\Framework\TestCase;

final class InMemoryStoreHoldTest extends TestCase
{
    use StoreHoldContract;

    private ?InMemoryStoreHold $hold = null;

    #[\Override]
    protected function hold(): StoreHold
    {
        return $this->hold ??= InMemoryStoreHold::create();
    }

    #[\Override]
    protected function holdElsewhere(): StoreHold
    {
        $this->hold();

        return $this->hold?->elsewhere() ?? InMemoryStoreHold::create();
    }
}
