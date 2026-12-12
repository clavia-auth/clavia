<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\X509;

use Clavia\Domain\Oidc\SigningKeyCertificate;

/**
 * The certificates {@see SelfSignedSigningKeyCertificates} built, by the kid of their key. A
 * certificate is kept for good: its key could never sign another one once it is retired.
 */
interface SigningKeyCertificateStore
{
    /** @param non-empty-string $kid */
    public function get(string $kid): ?SigningKeyCertificate;

    /**
     * Keep `$certificate` as `$kid`'s, unless the key has one already: the first one kept wins, and
     * is the one returned, so two processes building a key's certificate at once publish the same.
     *
     * @param non-empty-string $kid
     */
    public function putIfAbsent(string $kid, SigningKeyCertificate $certificate): SigningKeyCertificate;
}
