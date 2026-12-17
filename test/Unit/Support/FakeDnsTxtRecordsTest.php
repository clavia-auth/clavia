<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Support;

use Clavia\Application\Port\DnsTxtRecords;
use ClaviaTest\Support\Contract\DnsTxtRecordsContract;
use ClaviaTest\Support\Fake\FakeDnsTxtRecords;
use PHPUnit\Framework\TestCase;

/** The zone a test writes, held to the port's contract, and answering what it was given. */
final class FakeDnsTxtRecordsTest extends TestCase
{
    use DnsTxtRecordsContract;

    #[\Override]
    protected function dns(): DnsTxtRecords
    {
        return new FakeDnsTxtRecords();
    }

    public function testAPublishedRecordIsReadUntilWithdrawn(): void
    {
        $dns = new FakeDnsTxtRecords();
        $dns->publish('_clavia-challenge.login.acme.example', 'v=spf1 -all');
        $dns->publish('_clavia-challenge.login.acme.example', 'clavia-domain-verification=abc');

        self::assertSame(
            ['v=spf1 -all', 'clavia-domain-verification=abc'],
            $dns->at('_clavia-challenge.Login.acme.example'),
        );
        $dns->withdraw('_clavia-challenge.login.acme.example');
        self::assertSame([], $dns->at('_clavia-challenge.login.acme.example'));
    }
}
