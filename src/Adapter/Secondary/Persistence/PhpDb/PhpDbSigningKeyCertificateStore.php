<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Persistence\PhpDb;

use Clavia\Adapter\Secondary\Signing\X509\SigningKeyCertificateStore;
use Clavia\Domain\Oidc\SigningKeyCertificate;
use LogicException;

/**
 * Token signing keys' certificates in `oidc_signing_key_certificates`. The primary key arbitrates:
 * the first insert wins, and every writer reads back the row that won.
 */
final readonly class PhpDbSigningKeyCertificateStore implements SigningKeyCertificateStore
{
    public function __construct(private Database $database)
    {
    }

    #[\Override]
    public function get(string $kid): ?SigningKeyCertificate
    {
        /** @var array{certificate: string, valid_until: string}|null $row */
        $row = $this->database->fetchOne(
            'SELECT certificate, valid_until FROM oidc_signing_key_certificates'
            . ' WHERE tenant_id = :tenant AND kid = :kid',
            ['kid' => $kid],
        );

        return $row === null ? null : SigningKeyCertificate::of(
            (string) base64_decode($row['certificate'], true),
            Timestamp::fromDatabase($row['valid_until']),
        );
    }

    #[\Override]
    public function putIfAbsent(string $kid, SigningKeyCertificate $certificate): SigningKeyCertificate
    {
        $this->database->execute(
            <<<'SQL'
                INSERT INTO oidc_signing_key_certificates (kid, certificate, valid_until)
                VALUES (:kid, :certificate, :valid_until)
                ON CONFLICT (tenant_id, kid) DO NOTHING
                SQL,
            [
                'kid' => $kid,
                'certificate' => $certificate->base64(),
                'valid_until' => Timestamp::toDatabase($certificate->validUntil),
            ],
        );

        return $this->get($kid) ?? throw new LogicException('A certificate just kept cannot be read back.');
    }
}
