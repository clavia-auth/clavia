<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Integration\Http;

use Clavia\Adapter\Secondary\Http\HttpClientKeySets;
use Clavia\Adapter\Secondary\Http\OutboundUrlPolicy;
use Clavia\Adapter\Secondary\Redis\Keys;
use Clavia\Adapter\Secondary\Redis\RedisClientKeyCache;
use Clavia\Adapter\Secondary\Redis\RedisConnection;
use Clavia\Application\Port\ClientKeySets;
use Clavia\Domain\Client\JwksUri;
use ClaviaTest\Support\Contract\ClientKeySetsContract;
use ClaviaTest\Support\Fake\FakeHttpClient;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\IntegrationTestCase;
use ClaviaTest\Support\RecordingLogger;
use ClaviaTest\Support\RequestObjectSigner;
use ClaviaTest\Support\TestEnvironment;
use ClaviaTest\Support\TestStorage;
use Fig\Http\Message\StatusCodeInterface;
use Laminas\Diactoros\RequestFactory;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\Response\TextResponse;
use Psr\Http\Message\ResponseInterface;

/**
 * Clients' published key sets read over HTTP and kept in Redis (docs/design/signed-authorization-requests.md
 * §5.5), held to the contract its double passes, and to what only the wire can show: the outbound URL
 * policy, the size bound, no redirect followed, and a log that names the host and never the document.
 */
final class HttpClientKeySetsTest extends IntegrationTestCase
{
    use ClientKeySetsContract;

    private FrozenClock $clock;
    private FakeHttpClient $wire;
    private RecordingLogger $logger;
    private ?string $document = null;
    /** @var list<string> */
    private array $addresses = ['93.184.216.34'];

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->clock = new FrozenClock();
        $this->logger = new RecordingLogger();
        $this->wire = new FakeHttpClient(fn (): ResponseInterface => $this->document === null
            ? new TextResponse('down', StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE)
            : new TextResponse($this->document));
    }

    #[\Override]
    protected function keySets(): ClientKeySets
    {
        return new HttpClientKeySets(
            $this->wire,
            new RequestFactory(),
            new OutboundUrlPolicy(false, fn (): array => $this->addresses),
            new RedisClientKeyCache(new RedisConnection(TestEnvironment::redisUrl()), new Keys(TestStorage::scope())),
            $this->clock,
            $this->logger,
        );
    }

    #[\Override]
    protected function publish(?string $document): void
    {
        $this->document = $document;
    }

    #[\Override]
    protected function advance(int $seconds): void
    {
        $this->clock->advance($seconds);
    }

    public function testTheSetIsAskedForAsAKeySetFromTheUrlAsRegistered(): void
    {
        $this->publish(RequestObjectSigner::es256()->jwks()->toJson());

        $this->keySets()->current(JwksUri::fromString(self::URL));

        self::assertCount(1, $this->wire->requests);
        self::assertSame(self::URL, (string) $this->wire->requests[0]->getUri());
        self::assertStringStartsWith('application/jwk-set+json', $this->wire->requests[0]->getHeaderLine('Accept'));
    }

    public function testADocumentOverSixtyFourKibIsNotRead(): void
    {
        $this->publish(str_repeat(' ', HttpClientKeySets::MAX_BYTES) . RequestObjectSigner::es256()->jwks()->toJson());

        self::assertNull($this->keySets()->current(JwksUri::fromString(self::URL)));
        self::assertTrue($this->logger->hasRecordContaining('over 65536 bytes'));
    }

    /** A declared length over the bound is refused before anything of the body is read. */
    public function testADeclaredLengthOverTheBoundIsRefusedUnread(): void
    {
        $this->wire->answerWith(static fn (): ResponseInterface => new TextResponse(
            RequestObjectSigner::es256()->jwks()->toJson(),
            headers: ['Content-Length' => (string) (HttpClientKeySets::MAX_BYTES + 1)],
        ));

        self::assertNull($this->keySets()->current(JwksUri::fromString(self::URL)));
        self::assertTrue($this->logger->hasRecordContaining('over 65536 bytes'));
    }

    /** The policy is asked at every fetch: a name that now resolves inside the network is not reached. */
    public function testAUrlThePolicyRefusesIsNotFetched(): void
    {
        $this->publish(RequestObjectSigner::es256()->jwks()->toJson());
        $this->addresses = ['10.0.0.7'];

        self::assertNull($this->keySets()->current(JwksUri::fromString(self::URL)));
        self::assertSame([], $this->wire->requests);
    }

    public function testARedirectIsNotFollowed(): void
    {
        $this->wire->answerWith(static fn (): ResponseInterface => new Response(
            'php://memory',
            StatusCodeInterface::STATUS_FOUND,
            ['Location' => 'https://elsewhere.example/jwks.json'],
        ));

        self::assertNull($this->keySets()->current(JwksUri::fromString(self::URL)));
        self::assertCount(1, $this->wire->requests);
    }

    /** The host and why, for an operator; never what was served, which is the client's. */
    public function testAFailureIsLoggedByHostAndReason(): void
    {
        $this->publish(null);

        $this->keySets()->current(JwksUri::fromString(self::URL));

        self::assertTrue($this->logger->hasRecordContaining('keys.client.example'));
        self::assertTrue($this->logger->hasRecordContaining('it answered 503.'));
        self::assertFalse($this->logger->hasRecordContaining('down'));
    }
}
