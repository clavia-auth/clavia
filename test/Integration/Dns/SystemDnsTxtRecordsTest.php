<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Integration\Dns;

use Clavia\Adapter\Secondary\Dns\SystemDnsTxtRecords;
use Clavia\Application\Port\DnsTxtRecords;
use ClaviaTest\Support\Contract\DnsTxtRecordsContract;
use PHPUnit\Framework\TestCase;

/** The system resolver's adapter, held to the port's contract. */
final class SystemDnsTxtRecordsTest extends TestCase
{
    use DnsTxtRecordsContract;

    #[\Override]
    protected function dns(): DnsTxtRecords
    {
        return new SystemDnsTxtRecords();
    }
}
