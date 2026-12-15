<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Adapter\Secondary\Signing\X509\SigningKeyCertificateStore;
use Clavia\Domain\Oidc\SigningKeyCertificate;

/** Token signing keys' certificates in memory; the first one kept wins, as in the database. */
final class InMemorySigningKeyCertificateStore implements SigningKeyCertificateStore
{
    use TenantPartitioned;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['certificates'];

    /** @var array<string, SigningKeyCertificate> By kid. */
    private array $certificates = [];

    #[\Override]
    public function get(string $kid): ?SigningKeyCertificate
    {
        $this->partition();
        return $this->certificates[$kid] ?? null;
    }

    #[\Override]
    public function putIfAbsent(string $kid, SigningKeyCertificate $certificate): SigningKeyCertificate
    {
        $this->partition();
        return $this->certificates[$kid] ??= $certificate;
    }
}
