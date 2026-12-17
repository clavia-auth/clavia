<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Application\Port\DnsTxtRecords;
use PHPUnit\Framework\Attributes\Test;

/**
 * What every {@see DnsTxtRecords} does, the double's and the resolver's alike: a name with no record has none,
 * whether it exists or not. That a published record is read is the end-to-end stack's to show
 * (`custom_domains.feature`), against a DNS server of its own; no test of the suite owns a zone.
 */
trait DnsTxtRecordsContract
{
    abstract protected function dns(): DnsTxtRecords;

    #[Test]
    public function aNameThatDoesNotExistHasNoRecord(): void
    {
        // RFC 6761 §6.4: no name under .invalid exists, anywhere.
        self::assertSame([], $this->dns()->at('_clavia-challenge.login.acme.invalid'));
    }
}
