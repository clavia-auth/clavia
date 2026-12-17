<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\Remote;

/**
 * The keys of one provider (`CLAVIA_SIGNING_BACKEND`'s, or `CLAVIA_SAML_KEY_BACKEND`'s), built from a reference with
 * the instance's credentials: for the keys a tenant other than the system one keeps there, which are named by rows
 * rather than settings (docs/design/multi-tenancy-organisations.md §2). The composition root implements it, as it
 * builds the system tenant's keys; nothing is called at the provider until a key is used.
 */
interface RemoteKeyFactory
{
    /**
     * @throws InvalidKeyReference When the reference is not in the provider's form (an alias, for one).
     */
    public function signingKey(string $reference): RemoteSigningKey;

    /**
     * @throws InvalidKeyReference When the reference is not in the provider's form, or the provider decrypts nothing.
     */
    public function decryptionKey(string $reference): RemoteDecryptionKey;
}
