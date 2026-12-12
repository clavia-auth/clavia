<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Oidc;

use Clavia\Domain\Oidc\SigningKeyCertificate;
use Clavia\Domain\Shared\InvalidValue;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/** A certificate's encodings: RFC 7517 §4.7 (`x5c`), §4.9 (`x5t#S256`), RFC 7468 §5 (PEM). */
final class SigningKeyCertificateTest extends TestCase
{
    private const string DER = "\x30\x03\x02\x01\x01";

    /** @psalm-suppress WeakHash The SHA-1 fingerprint is checked against the one computed here. */
    public function testItIsWrittenEachWayARelyingPartyReadsIt(): void
    {
        $certificate = SigningKeyCertificate::of(self::DER, new DateTimeImmutable('2036-03-04T09:00:00Z'));

        self::assertSame(self::DER, $certificate->der());
        self::assertSame('MAMCAQE=', $certificate->base64(), 'Standard base64, padded, as x5c carries it.');
        self::assertSame("-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n", $certificate->pem());
        self::assertSame(hash('sha1', self::DER), $certificate->sha1());
        self::assertSame(hash('sha256', self::DER), $certificate->sha256());
        self::assertSame(
            rtrim(strtr(base64_encode(hash('sha256', self::DER, true)), '+/', '-_'), '='),
            $certificate->thumbprintS256(),
            'base64url, unpadded.',
        );
    }

    public function testAPemWrapsItsBase64At64Columns(): void
    {
        $der = "\x30\x81\x80" . str_repeat("\x00", 128);

        $lines = explode("\n", SigningKeyCertificate::of($der, new DateTimeImmutable())->pem());

        self::assertSame(64, strlen($lines[1]));
        self::assertSame(base64_encode($der), $lines[1] . $lines[2] . $lines[3]);
    }

    #[TestWith([''])]
    #[TestWith(['-----BEGIN CERTIFICATE-----'])]
    public function testWhatIsNotADerSequenceIsRefused(string $notDer): void
    {
        $this->expectException(InvalidValue::class);

        SigningKeyCertificate::of($notDer, new DateTimeImmutable());
    }
}
