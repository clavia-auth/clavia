<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Integration\Http;

use Clavia\Bootstrap\Container\HttpClientFactory;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\InvalidArgumentException;
use GuzzleHttp\Exception\ResponseException;
use GuzzleHttp\Handler\CurlHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\RequestOptions;
use PHPUnit\Framework\TestCase;

/**
 * What the outbound clients rely on, against a real server (#390): cURL, the transport they name, connects to
 * the address `CURLOPT_RESOLVE` pins (`PinCheckedAddresses` hands it the addresses the policy checked), which
 * Guzzle's streaming path cannot do; and the factory's progress callback stops a download past
 * {@see HttpClientFactory::MAX_DOWNLOAD_BYTES} even when the body's length is not declared.
 *
 * The name `pinned.test` resolves nowhere: a request that arrives was sent to the pinned address.
 */
final class OutboundTransportTest extends TestCase
{
    /** @var resource|null */
    private static $server = null;
    private static int $port = 0;

    #[\Override]
    public static function setUpBeforeClass(): void
    {
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        self::assertIsResource($socket);
        $name = (string) stream_socket_get_name($socket, false);
        self::$port = (int) substr($name, (int) strrpos($name, ':') + 1);
        fclose($socket);

        $server = proc_open(
            [PHP_BINARY, '-S', '127.0.0.1:' . self::$port, __DIR__ . '/fixtures/outbound-server.php'],
            [['pipe', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']],
            $pipes,
        );
        self::assertIsResource($server);
        self::$server = $server;
        for ($tries = 0; $tries < 50; $tries++) {
            $probe = @fsockopen('127.0.0.1', self::$port);
            if ($probe !== false) {
                fclose($probe);

                return;
            }
            usleep(100_000);
        }
        self::fail('The test server did not start.');
    }

    #[\Override]
    public static function tearDownAfterClass(): void
    {
        if (self::$server !== null) {
            proc_terminate(self::$server);
            proc_close(self::$server);
        }
    }

    public function testCurlConnectsToThePinnedAddress(): void
    {
        $response = self::client()->get(self::url('/small'));

        self::assertSame('{"ok":true}', (string) $response->getBody());
    }

    /**
     * Why the clients never stream: Guzzle hands a streaming request to its PHP-stream handler, which cannot pin,
     * and refuses the pinning outright. A streaming client fails wherever pinning applies.
     */
    public function testTheStreamingPathCannotPin(): void
    {
        $this->expectException(InvalidArgumentException::class);

        /** @psalm-suppress MixedArgumentTypeCoercion The shared client's options, plus the one this test is about. */
        new Client(self::options(HandlerStack::create()) + [RequestOptions::STREAM => true])->get(self::url('/small'));
    }

    public function testADownloadOfUndeclaredLengthStopsAtTheBound(): void
    {
        try {
            self::client()->get(self::url('/large'));
            self::fail('Four MiB were downloaded.');
        } catch (ResponseException $stopped) {
            self::assertStringContainsString('aborted by the progress callback', $stopped->getMessage());
        }
    }

    /** The download bound counts wire bytes: nothing is asked compressed, nor expanded when sent so anyway. */
    public function testACompressedAnswerIsNeitherAskedForNorExpanded(): void
    {
        $asked = self::client()->get(self::url('/accept-encoding'));
        $bomb = self::client()->get(self::url('/gzip'));

        self::assertSame('null', (string) $asked->getBody(), 'No Accept-Encoding sent.');
        self::assertLessThan(65_536, strlen((string) $bomb->getBody()), 'Kept compressed, never 8 MiB.');
    }

    private static function client(): Client
    {
        return new Client(self::options(HandlerStack::create(new CurlHandler())));
    }

    /**
     * The factory's bounds, its download limit, and the pinning `PinCheckedAddresses` would add.
     *
     * @return array<string, mixed>
     */
    private static function options(HandlerStack $handlers): array
    {
        return [
            'handler' => $handlers,
            RequestOptions::CONNECT_TIMEOUT => HttpClientFactory::CONNECT_TIMEOUT,
            RequestOptions::TIMEOUT => HttpClientFactory::TIMEOUT,
            RequestOptions::ALLOW_REDIRECTS => false,
            RequestOptions::HTTP_ERRORS => false,
            RequestOptions::PROGRESS => HttpClientFactory::pastTheBound(...),
            RequestOptions::DECODE_CONTENT => false,
            'curl' => [CURLOPT_RESOLVE => [sprintf('pinned.test:%d:127.0.0.1', self::$port)]],
        ];
    }

    private static function url(string $path): string
    {
        return sprintf('http://pinned.test:%d%s', self::$port, $path);
    }
}
