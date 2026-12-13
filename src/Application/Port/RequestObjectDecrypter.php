<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

use Clavia\Domain\OAuth2\RequestObject\ContentEncryption;
use Clavia\Domain\OAuth2\RequestObject\EncryptionAlgorithm;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectRefusal;

/**
 * Opens a request object a client encrypted to this server (RFC 9101 §6.1, RFC 7516;
 * docs/design/encrypted-request-objects.md §5.2), and only that: the JOSE work. What it holds is then read as a
 * signed request object, by {@see RequestObjectVerifier}.
 */
interface RequestObjectDecrypter
{
    /**
     * The payload of `$jwe` when it is a compact JWE whose protected header names an `alg` of `$algorithms`, an `enc`
     * of `$encryptions`, the `kid` of an encryption key this server holds and that still decrypts, no `zip` and no
     * `crit`; whose content key unwraps and whose content authenticates; and whose payload is a compact JWS.
     * Otherwise {@see RequestObjectRefusal::Decryption}, or {@see RequestObjectRefusal::Unsigned} for a payload that is
     * no JWS.
     *
     * The header is checked before any key is used, and a content key that does not unwrap is replaced by a random one
     * (RFC 7516 §11.5): every failure past the header takes the same steps.
     *
     * @param non-empty-list<EncryptionAlgorithm> $algorithms
     * @param non-empty-list<ContentEncryption>   $encryptions
     */
    #[\NoDiscard]
    public function decrypt(string $jwe, array $algorithms, array $encryptions): string|RequestObjectRefusal;
}
