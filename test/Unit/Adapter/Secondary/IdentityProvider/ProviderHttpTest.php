<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Secondary\IdentityProvider;

use Clavia\Adapter\Secondary\IdentityProvider\ProviderHttp;
use Clavia\Application\Port\IdentityProviderFailed;
use ClaviaTest\Support\Fake\FakeHttpClient;
use ClaviaTest\Support\RecordingLogger;
use Laminas\Diactoros\RequestFactory;
use Laminas\Diactoros\Response\JsonResponse;
use Laminas\Diactoros\Response\TextResponse;
use Laminas\Diactoros\StreamFactory;
use Psr\Http\Message\ResponseInterface;
use PHPUnit\Framework\TestCase;

/**
 * A provider's answers, bounded (#390): a broken or hostile provider cannot push more than
 * {@see ProviderHttp::MAX_BYTES} into memory, whatever it is asked for.
 */
final class ProviderHttpTest extends TestCase
{
    public function testAnAnswerWithinTheBoundIsRead(): void
    {
        $http = self::http(new JsonResponse(['keys' => []]), new RecordingLogger());

        self::assertSame(['keys' => []], $http->get('acme', 'https://idp.example/jwks'));
    }

    public function testAnAnswerOverTheBoundIsAFailureNamedInTheLog(): void
    {
        $logger = new RecordingLogger();
        $http = self::http(new TextResponse(str_repeat(' ', ProviderHttp::MAX_BYTES + 1)), $logger);

        try {
            $http->get('acme', 'https://idp.example/jwks');
            self::fail('An oversized answer was read.');
        } catch (IdentityProviderFailed) {
            self::assertTrue($logger->hasRecordContaining('answered over 262144 bytes'));
        }
    }

    public function testATokenAnswerIsBoundedToo(): void
    {
        $http = self::http(
            new JsonResponse([], headers: ['Content-Length' => (string) (ProviderHttp::MAX_BYTES + 1)]),
            new RecordingLogger(),
        );

        $this->expectException(IdentityProviderFailed::class);
        $http->postForm('acme', 'https://idp.example/token', ['grant_type' => 'authorization_code']);
    }

    private static function http(ResponseInterface $answer, RecordingLogger $logger): ProviderHttp
    {
        return new ProviderHttp(
            new FakeHttpClient(static fn (): ResponseInterface => $answer),
            new RequestFactory(),
            new StreamFactory(),
            $logger,
        );
    }
}
