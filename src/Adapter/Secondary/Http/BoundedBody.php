<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Http;

use Psr\Http\Message\ResponseInterface;

/**
 * A response body read up to a bound, for what this server fetches from addresses an operator or a client
 * gave it: metadata, discovery, key sets, a provider's answers.
 *
 * The outbound client streams ({@see \Clavia\Bootstrap\Container\HttpClientFactory}), so the body comes off
 * the connection as it is read here: a body declared longer than the bound (`Content-Length`) is refused
 * unread, and one that is not declared is read no further than the bound. Either way, no more than that
 * reaches memory, however much the other end sends within the timeout.
 */
final class BoundedBody
{
    private const int CHUNK_BYTES = 16_384;

    private function __construct()
    {
    }

    /**
     * The body, or null when it is longer than `$maxBytes`. The stream is closed either way.
     *
     * @param positive-int $maxBytes
     */
    public static function read(ResponseInterface $response, int $maxBytes): ?string
    {
        $body = $response->getBody();
        $length = $response->getHeaderLine('Content-Length');
        if (ctype_digit($length) && (int) $length > $maxBytes) {
            $body->close();

            return null;
        }

        $read = '';
        while (! $body->eof() && strlen($read) <= $maxBytes) {
            $chunk = $body->read(self::CHUNK_BYTES);
            if ($chunk === '') {
                break;
            }
            $read .= $chunk;
        }
        $body->close();

        return strlen($read) > $maxBytes ? null : $read;
    }
}
