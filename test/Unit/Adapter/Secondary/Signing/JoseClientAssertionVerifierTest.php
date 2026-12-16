<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Secondary\Signing;

use Clavia\Adapter\Secondary\Signing\Jose\JoseClientAssertionVerifier;
use Clavia\Application\Port\ClientAssertionVerifier;
use ClaviaTest\Support\Contract\ClientAssertionVerifierContract;
use PHPUnit\Framework\TestCase;

final class JoseClientAssertionVerifierTest extends TestCase
{
    use ClientAssertionVerifierContract;

    #[\Override]
    protected function verifier(): ClientAssertionVerifier
    {
        return new JoseClientAssertionVerifier();
    }
}
