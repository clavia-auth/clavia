<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Secondary\Http\OutboundUrlPolicy;
use Clavia\Adapter\Secondary\Http\PinCheckedAddresses;
use GuzzleHttp\Client;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\RequestOptions;
use Psr\Container\ContainerInterface;
use Psr\Http\Client\ClientInterface;

/**
 * The PSR-18 client for a download whose size the caller bounds: {@see HttpClientFactory}'s timeouts, pinning
 * and no redirects, and `stream`, so the body is read from the connection as the caller reads it, never
 * buffered whole first. A caller that stops at its limit (a client's key set, 64 KiB) has then downloaded no
 * more than that, however much the other end sends within the timeout.
 */
final class BoundedDownloadHttpClientFactory
{
    public const string SERVICE = 'clavia.http.bounded-download';

    public function __invoke(ContainerInterface $container): ClientInterface
    {
        /** @var OutboundUrlPolicy $policy */
        $policy = $container->get(OutboundUrlPolicy::class);
        $handlers = HandlerStack::create();
        $handlers->push(new PinCheckedAddresses($policy), 'pin-checked-addresses');

        return new Client([
            'handler' => $handlers,
            RequestOptions::CONNECT_TIMEOUT => HttpClientFactory::CONNECT_TIMEOUT,
            RequestOptions::TIMEOUT => HttpClientFactory::TIMEOUT,
            RequestOptions::ALLOW_REDIRECTS => false,
            RequestOptions::HTTP_ERRORS => false,
            RequestOptions::STREAM => true,
        ]);
    }
}
