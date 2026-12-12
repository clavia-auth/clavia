<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Adapter\Secondary\Signing\X509\SigningKeyCertificateStore;
use Clavia\Domain\Oidc\SigningKeyCertificate;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;

/** What every {@see SigningKeyCertificateStore} must do: keep a key's certificate whole, the first one for good. */
trait SigningKeyCertificateStoreContract
{
    abstract protected function certificateStore(): SigningKeyCertificateStore;

    #[Test]
    public function aKeptCertificateIsReadBackWhole(): void
    {
        $certificate = SigningKeyCertificate::of("\x30\x03\x02\x01\x01", new DateTimeImmutable('2036-03-04T09:00:00Z'));

        self::assertNull($this->certificateStore()->get('kid-1'));
        $kept = $this->certificateStore()->putIfAbsent('kid-1', $certificate);

        self::assertEquals($certificate, $kept);
        self::assertEquals($certificate, $this->certificateStore()->get('kid-1'));
        self::assertNull($this->certificateStore()->get('kid-2'));
    }

    #[Test]
    public function theFirstCertificateKeptForAKeyWins(): void
    {
        $first = SigningKeyCertificate::of("\x30\x03\x02\x01\x01", new DateTimeImmutable('2036-03-04T09:00:00Z'));
        $second = SigningKeyCertificate::of("\x30\x03\x02\x01\x02", new DateTimeImmutable('2037-03-04T09:00:00Z'));
        $this->certificateStore()->putIfAbsent('kid-1', $first);

        // A second process that built its own at the same moment publishes the one that was kept.
        self::assertEquals($first, $this->certificateStore()->putIfAbsent('kid-1', $second));
        self::assertEquals($first, $this->certificateStore()->get('kid-1'));
    }
}
