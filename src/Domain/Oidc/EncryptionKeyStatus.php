<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Oidc;

/**
 * Where an encryption key is in its life (docs/design/encrypted-request-objects.md §2): next, then active, then
 * retired, never back. A key may also be created active, when there is no next key to promote: the first one.
 */
enum EncryptionKeyStatus: string
{
    /** Published, so clients can encrypt to it ahead of a rotation; it decrypts what they send. At most one. */
    case Next = 'next';

    /** Published: the key clients encrypt request objects to. At most one. */
    case Active = 'active';

    /** No longer published; still decrypts what clients encrypted to it until its grace ends. */
    case Retired = 'retired';
}
