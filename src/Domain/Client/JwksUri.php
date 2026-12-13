<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Client;

use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\Url;

/**
 * Where a client publishes the public keys that verify what it signs: `jwks_uri` (RFC 7591 §2;
 * docs/design/signed-authorization-requests.md §5.5). Its alternative to registering them here
 * (`jwks`): the client rotates its keys by changing what the URL serves, and this server reads it
 * again when an object names a key it has not seen.
 *
 * An https URL without a fragment, kept as written. Which addresses it may reach is not the domain's
 * to know: the outbound URL policy decides that, at registration and at every fetch.
 */
final readonly class JwksUri
{
    private function __construct(public Url $uri)
    {
    }

    /**
     * @throws InvalidValue When it is not an https URL (RFC 7591 §2 leaves it to the server; a key set
     *                      read in clear could be swapped on the way), or has a fragment.
     */
    public static function fromString(string $value): self
    {
        $uri = Url::fromString($value);
        if (! $uri->isHttps()) {
            throw new InvalidValue('A key set URL (jwks_uri) must be an https URL.');
        }
        if ($uri->hasFragment()) {
            throw new InvalidValue('A key set URL (jwks_uri) must not contain a fragment.');
        }

        return new self($uri);
    }
}
