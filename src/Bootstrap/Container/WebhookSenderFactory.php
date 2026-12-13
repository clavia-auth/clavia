<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Secondary\Http\HttpWebhookSender;
use Clavia\Adapter\Secondary\Http\OutboundUrlPolicy;
use GuzzleHttp\Client;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;

/**
 * The webhook sender, on a client of its own: the shared one's cURL, pinning, timeouts, download bound and no
 * redirects ({@see HttpClientFactory::pinnedOptions()}). A receiver's answer is not read, only its status; cURL
 * downloads no more than the bound of it. Not streamed: Guzzle would hand a streaming request to its PHP-stream
 * handler, which ignores the pinning (docs/design/webhooks.md §2, "Timeouts").
 */
final class WebhookSenderFactory
{
    public function __invoke(ContainerInterface $container): HttpWebhookSender
    {
        /** @var OutboundUrlPolicy $policy */
        $policy = $container->get(OutboundUrlPolicy::class);
        /** @var RequestFactoryInterface $requests */
        $requests = $container->get(RequestFactoryInterface::class);
        /** @var StreamFactoryInterface $streams */
        $streams = $container->get(StreamFactoryInterface::class);

        return new HttpWebhookSender(
            new Client(HttpClientFactory::pinnedOptions($policy)),
            $requests,
            $streams,
            $policy,
        );
    }
}
