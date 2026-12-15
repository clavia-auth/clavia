<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Application\Port\TenantRotation;
use Clavia\Domain\Tenancy\TenantId;
use PHPUnit\Framework\Attributes\Test;

trait TenantRotationContract
{
    abstract protected function rotation(): TenantRotation;

    #[Test]
    public function eachWorkerHasItsOwnPlaceInTheRotation(): void
    {
        $rotation = $this->rotation();
        $globex = TenantId::fromString('5d3c0b8e-6a0f-4e2b-9a6d-1f0e2c3b4a59');

        self::assertNull($rotation->nextStart('webhooks:deliver'), 'None recorded yet.');
        $rotation->startNextAt('webhooks:deliver', $globex);
        $rotation->startNextAt('jobs:run', TenantId::system());

        self::assertTrue($globex->equals($rotation->nextStart('webhooks:deliver') ?? TenantId::system()));
        self::assertTrue(TenantId::system()->equals($rotation->nextStart('jobs:run') ?? $globex));
        $rotation->startNextAt('webhooks:deliver', TenantId::system());
        self::assertTrue(TenantId::system()->equals($rotation->nextStart('webhooks:deliver') ?? $globex));
    }
}
