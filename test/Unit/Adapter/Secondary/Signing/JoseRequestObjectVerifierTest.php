<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Secondary\Signing;

use Clavia\Adapter\Secondary\Signing\Jose\JoseRequestObjectVerifier;
use Clavia\Application\Port\RequestObjectVerifier;
use ClaviaTest\Support\Contract\RequestObjectVerifierContract;
use PHPUnit\Framework\TestCase;

/**
 * The request object verifier on `web-token/jwt-library`, held to its contract with real keys.
 */
final class JoseRequestObjectVerifierTest extends TestCase
{
    use RequestObjectVerifierContract;

    #[\Override]
    protected function verifier(): RequestObjectVerifier
    {
        return new JoseRequestObjectVerifier();
    }
}
