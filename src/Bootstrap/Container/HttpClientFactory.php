<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Secondary\Http\BoundedBody;
use Clavia\Adapter\Secondary\Http\OutboundUrlPolicy;
use Clavia\Adapter\Secondary\Http\PinCheckedAddresses;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\CurlHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\RequestOptions;
use Psr\Container\ContainerInterface;
use Psr\Http\Client\ClientInterface;

/**
 * The PSR-18 client every outbound request goes through: Guzzle, and nothing outside
 * this factory knows it.
 *
 * Bounded, because a provider that hangs must not hold a PHP-FPM worker: a request
 * that cannot connect in a few seconds, or finish in ten, fails like any other refusal.
 * Redirects are not followed — an endpoint that answers with one is misconfigured, and
 * following it would send a client secret wherever the redirect pointed.
 *
 * Every request passes the outbound policy and goes to the addresses it checked
 * ({@see PinCheckedAddresses}): the server fetches URLs an operator typed in, and the
 * guard against aiming it at its own network must hold at the moment of the fetch.
 *
 * Its transport is cURL, named rather than chosen, because pinning is cURL's: Guzzle's default
 * chooser hands a streaming request to its PHP-stream handler, which cannot pin (Guzzle 8 refuses the
 * `curl` option there, so such a request fails outright). So nothing here streams; instead the
 * transfer is aborted once the size declared or downloaded passes {@see MAX_DOWNLOAD_BYTES} (the
 * `progress` option, which a cURL handler honours), and each caller reads its own, smaller bound
 * through {@see BoundedBody}. No answer puts more than that into memory, however much the other end
 * sends within the timeout.
 */
final class HttpClientFactory
{
    public const float CONNECT_TIMEOUT = 5.0;

    public const float TIMEOUT = 10.0;

    /** The most any answer is downloaded: the largest bound a caller needs, SAML metadata's 1 MiB. */
    public const int MAX_DOWNLOAD_BYTES = 1_048_576;

    public function __invoke(ContainerInterface $container): ClientInterface
    {
        /** @var OutboundUrlPolicy $policy */
        $policy = $container->get(OutboundUrlPolicy::class);
        return new Client(self::pinnedOptions($policy));
    }

    /**
     * The options every client fetching addresses someone gave this server shares: cURL, pinned to the
     * addresses the policy checked, bounded in time and in what it downloads (never decompressed, so the
     * bound is what reaches memory), following no redirect.
     *
     * @return array<string, mixed>
     */
    public static function pinnedOptions(OutboundUrlPolicy $policy): array
    {
        $handlers = HandlerStack::create(new CurlHandler());
        $handlers->push(new PinCheckedAddresses($policy), 'pin-checked-addresses');

        return [
            'handler' => $handlers,
            RequestOptions::CONNECT_TIMEOUT => self::CONNECT_TIMEOUT,
            RequestOptions::TIMEOUT => self::TIMEOUT,
            RequestOptions::ALLOW_REDIRECTS => false,
            RequestOptions::HTTP_ERRORS => false,
            RequestOptions::PROGRESS => self::pastTheBound(...),
            // The bound counts bytes on the wire: a compressed answer within it could expand to far more once
            // decoded. Nothing asks for compression, and an answer compressed anyway stays as it came, which no
            // caller can read, rather than expanding.
            RequestOptions::DECODE_CONTENT => false,
        ];
    }

    /**
     * Guzzle's progress callback: true, which makes cURL abort the transfer, once the body declared or received
     * is longer than {@see MAX_DOWNLOAD_BYTES}.
     */
    public static function pastTheBound(int $downloadTotal, int $downloaded): bool
    {
        return $downloadTotal > self::MAX_DOWNLOAD_BYTES || $downloaded > self::MAX_DOWNLOAD_BYTES;
    }
}
