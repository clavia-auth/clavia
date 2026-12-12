<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Integration\Persistence;

use Clavia\Adapter\Secondary\Persistence\PhpDb\PhpDbSigningKeyCertificateStore;
use Clavia\Adapter\Secondary\Signing\X509\SigningKeyCertificateStore;
use ClaviaTest\Support\Contract\SigningKeyCertificateStoreContract;
use ClaviaTest\Support\IntegrationTestCase;
use ClaviaTest\Support\TestStorage;

/** Token signing keys' certificates in `oidc_signing_key_certificates`. */
final class PhpDbSigningKeyCertificateStoreTest extends IntegrationTestCase
{
    use SigningKeyCertificateStoreContract;

    #[\Override]
    protected function certificateStore(): SigningKeyCertificateStore
    {
        return new PhpDbSigningKeyCertificateStore(TestStorage::database());
    }
}
