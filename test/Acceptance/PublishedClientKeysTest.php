<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Adapter\Secondary\Http\OutboundUrlPolicy;
use Clavia\Bootstrap\Container\BoundedDownloadHttpClientFactory;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\JwksUri;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FakeHttpClient;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\RequestObjectSigner;
use Fig\Http\Message\StatusCodeInterface;
use Laminas\Diactoros\Response\TextResponse;
use Psr\Http\Message\ResponseInterface;

/**
 * A client whose keys are at its `jwks_uri` (RFC 7591 §2; docs/design/signed-authorization-requests.md §5.5,
 * #384): it signs requests with them, rotates them by changing what the URL serves, and keeps signing in on
 * the last keys read while the URL fails.
 */
final class PublishedClientKeysTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;

    private const string ISSUER = 'https://auth.clavia.test';
    private const string JWKS_URI = 'https://keys.client.example/jwks.json';

    private FrozenClock $clock;
    private FakeHttpClient $wire;
    private ?string $published = null;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->clock = $this->freezeClock();
        $this->wire = new FakeHttpClient(fn (): ResponseInterface => $this->published === null
            ? new TextResponse('down', StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE)
            : new TextResponse($this->published, headers: ['Content-Type' => 'application/jwk-set+json']));
        $this->container()->setService(BoundedDownloadHttpClientFactory::SERVICE, $this->wire);
        $this->container()->setService(
            OutboundUrlPolicy::class,
            new OutboundUrlPolicy(false, static fn (): array => ['93.184.216.34']),
        );
        $this->publicClient();
        /** @var ClientRepository $clients */
        $clients = $this->container()->get(ClientRepository::class);
        $client = $clients->find(ClientId::fromString(self::TEST_CLIENT_ID));
        self::assertNotNull($client);
        $clients->save($client->withRequestObjects(null, null, true, JwksUri::fromString(self::JWKS_URI)));
    }

    public function testAnObjectSignedWithAPublishedKeyIsTaken(): void
    {
        $signer = RequestObjectSigner::es256('2026-01');
        $this->published = $signer->jwks()->toJson();

        self::assertSame(StatusCodeInterface::STATUS_CREATED, $this->push($signer)->getStatusCode());
        self::assertCount(1, $this->wire->requests);
        self::assertSame(self::JWKS_URI, (string) $this->wire->requests[0]->getUri());
    }

    /** A rotation at the client is picked up on the first object naming the new key. */
    public function testARotationAtTheUrlIsPickedUpOnTheFirstUnknownKey(): void
    {
        $old = RequestObjectSigner::es256('2026-01');
        $this->published = $old->jwks()->toJson();
        $this->push($old);

        $this->clock->advance(60);
        $new = RequestObjectSigner::es256('2026-02');
        $this->published = $new->jwks()->toJson();
        $rotated = $this->push($new);

        self::assertSame(StatusCodeInterface::STATUS_CREATED, $rotated->getStatusCode(), (string) $rotated->getBody());
        self::assertCount(2, $this->wire->requests, 'Read once, then once more for the new key.');
    }

    /** A made-up `kid` within the minute is refused without making this server fetch again. */
    public function testAnUnknownKeyWithinTheMinuteIsRefusedWithoutAnotherFetch(): void
    {
        $known = RequestObjectSigner::es256('2026-01');
        $this->published = $known->jwks()->toJson();
        $this->push($known);

        $refused = $this->push(RequestObjectSigner::es256('made-up'));

        self::assertSame('invalid_request_object', self::json($refused)['error'] ?? null);
        self::assertCount(1, $this->wire->requests);
    }

    /** The last keys read stand in while the URL fails, past their hour. */
    public function testTheLastKeysReadStandInWhileTheUrlFails(): void
    {
        $signer = RequestObjectSigner::es256('2026-01');
        $this->published = $signer->jwks()->toJson();
        $this->push($signer);

        $this->published = null;
        $this->clock->advance(7200);

        self::assertSame(StatusCodeInterface::STATUS_CREATED, $this->push($signer)->getStatusCode());
    }

    public function testAUrlThatHasNeverBeenReadIsRefusedAndLogged(): void
    {
        $refused = $this->push(RequestObjectSigner::es256('2026-01'));

        self::assertSame('invalid_request_object', self::json($refused)['error'] ?? null);
        self::assertTrue($this->logger->hasRecordContaining('keys_unavailable'));
        self::assertTrue($this->logger->hasRecordContaining('keys.client.example'));
    }

    private function push(RequestObjectSigner $signer): ResponseInterface
    {
        return $this->post('/oauth2/par', [
            'client_id' => self::TEST_CLIENT_ID,
            'request' => $signer->sign(RequestObjectSigner::claims(self::TEST_CLIENT_ID, self::ISSUER, [
                'response_type' => 'code',
                'redirect_uri' => self::TEST_REDIRECT_URI,
                'scope' => 'openid',
                'code_challenge' => $this->makePkcePair()[1],
                'code_challenge_method' => 'S256',
            ], $this->clock->now()->getTimestamp())),
        ]);
    }
}
