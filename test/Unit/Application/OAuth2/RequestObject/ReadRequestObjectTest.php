<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\OAuth2\RequestObject;

use Clavia\Application\OAuth2\RequestObject\ReadRequestObject;
use Clavia\Application\OAuth2\RequestObject\RequestObjectThrottle;
use Clavia\Application\OAuth2\RequestParameters;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\Client\ClientType;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\Client\JwksUri;
use Clavia\Domain\Client\ResponseType;
use Clavia\Domain\OAuth2\ErrorCode;
use Clavia\Domain\OAuth2\OAuth2Error;
use Clavia\Domain\OAuth2\RequestObject\ContentEncryption;
use Clavia\Domain\OAuth2\RequestObject\EncryptionAlgorithm;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectEncryption;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectClaims;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectRefusal;
use Clavia\Domain\Shared\Url;
use ClaviaTest\Support\Fake\FakeRequestObjectDecrypter;
use ClaviaTest\Support\Fake\FakeRequestObjectVerifier;
use ClaviaTest\Support\Fake\FixedHosts;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryAttemptCounter;
use ClaviaTest\Support\Fake\InMemoryClientKeySets;
use ClaviaTest\Support\RequestObjectSigner;
use DateTimeImmutable;
use PHPUnit\Framework\TestCase;

/**
 * The one door a signed authorization request goes through (docs/design/signed-authorization-requests.md
 * §5.2): the client's keys and algorithm handed to the verifier, the claims held to their rules, and
 * every refusal one `invalid_request_object` whose reason is for the log alone.
 */
final class ReadRequestObjectTest extends TestCase
{
    private const string ISSUER = 'https://auth.clavia.test';

    private const string JWKS_URI = 'https://keys.app.test/jwks.json';

    private const string ADDRESS = '192.0.2.1';

    /** What a JWE looks like to the reader: five parts. The decrypter is a double here. */
    private const string JWE = 'eyJhbGciOiJSU0EtT0FFUC0yNTYifQ.k.i.c.t';

    private FakeRequestObjectVerifier $verifier;
    private FrozenClock $clock;
    private InMemoryClientKeySets $keySets;
    private FakeRequestObjectDecrypter $decrypter;
    private RequestObjectThrottle $throttle;
    private ReadRequestObject $read;

    #[\Override]
    protected function setUp(): void
    {
        $this->clock = new FrozenClock();
        $this->verifier = new FakeRequestObjectVerifier(new RequestObjectClaims(self::claims($this->clock->now())));
        $this->keySets = new InMemoryClientKeySets($this->clock);
        $this->decrypter = new FakeRequestObjectDecrypter('inner.signed.object');
        $this->throttle = new RequestObjectThrottle(new InMemoryAttemptCounter($this->clock), 3, 900);
        $this->read = $this->reader();
    }

    /** RFC 9101 §6.3: only the object's parameters count; the outer ones are gone. */
    public function testTheObjectsParametersAreTheRequest(): void
    {
        $outer = self::outer(['redirect_uri' => 'https://evil.test/cb', 'state' => 'outer']);

        $parameters = ($this->read)($outer, self::client(), self::ADDRESS);

        self::assertSame('https://app.test/cb', $parameters->get('redirect_uri'));
        self::assertSame('inner', $parameters->get('state'));
        self::assertSame('app', $parameters->get('client_id'));
        self::assertNull($parameters->get('request'));
        self::assertSame(RequestObjectAlgorithm::cases(), $this->verifier->allowed);
    }

    public function testAPinnedAlgorithmIsTheOnlyOneAllowed(): void
    {
        ($this->read)(self::outer(), self::client(RequestObjectAlgorithm::Ed25519), self::ADDRESS);

        self::assertSame([RequestObjectAlgorithm::Ed25519], $this->verifier->allowed);
    }

    public function testAClientWithoutKeysHasNothingToVerifyWith(): void
    {
        $this->assertRefused(RequestObjectRefusal::UnknownKey, self::outer(), self::client(withKeys: false));
    }

    public function testTheVerifiersRefusalIsKeptForTheLog(): void
    {
        $this->verifier->answer(RequestObjectRefusal::BadSignature);

        $this->assertRefused(RequestObjectRefusal::BadSignature, self::outer(), self::client());
    }

    /** The claims are checked against this server's issuer and clock, once the signature stands. */
    public function testAnExpiredObjectIsRefused(): void
    {
        $this->verifier->answer(new RequestObjectClaims(self::claims($this->clock->now()->modify('-2 hours'))));

        $this->assertRefused(RequestObjectRefusal::Lifetime, self::outer(), self::client());
    }

    public function testAnOversizedObjectIsRefusedUnread(): void
    {
        $this->assertRefused(
            RequestObjectRefusal::Malformed,
            self::outer(['request' => str_repeat('a', ReadRequestObject::MAX_BYTES + 1)]),
            self::client(),
        );
        self::assertSame([], $this->verifier->allowed, 'Never handed to the verifier.');
    }

    public function testAnObjectBesideARequestUriOrSentTwiceIsAMalformedRequest(): void
    {
        foreach (
            [
                self::outer(['request_uri' => 'urn:ietf:params:oauth:request_uri:x']),
                RequestParameters::fromPairs([['client_id', 'app'], ['request', 'a.b.c'], ['request', 'd.e.f']]),
            ] as $request
        ) {
            try {
                ($this->read)($request, self::client(), self::ADDRESS);
                self::fail('Expected a refusal.');
            } catch (OAuth2Error $error) {
                self::assertSame(ErrorCode::InvalidRequest, $error->error);
            }
        }
    }

    /** RFC 7591 §2: the keys a client publishes verify its objects as registered ones would. */
    public function testThePublishedKeysVerifyAnObject(): void
    {
        $published = RequestObjectSigner::es256('published')->jwks();
        $this->keySets->publish(self::JWKS_URI, $published->toJson());

        ($this->read)(self::outer(), self::publishingClient(), self::ADDRESS);

        self::assertSame(
            [$published->toArray()],
            array_map(static fn (ClientJwks $keys): array => $keys->toArray(), $this->verifier->keys),
        );
    }

    public function testAUrlThatCannotBeReadIsRefused(): void
    {
        $this->keySets->publish(self::JWKS_URI, null);

        $this->assertRefused(RequestObjectRefusal::KeysUnavailable, self::outer(), self::publishingClient());
    }

    /** A rotation at the client: an object naming a key the set read lacks has the set read again, once. */
    public function testAKeyTheSetLacksHasItReadAgainOnce(): void
    {
        $this->keySets->publish(self::JWKS_URI, RequestObjectSigner::es256('old')->jwks()->toJson());
        $this->verifier->answerBy(
            fn (ClientJwks $keys): RequestObjectClaims|RequestObjectRefusal => $keys->keys[0]->kid() === 'new'
                ? new RequestObjectClaims(self::claims($this->clock->now()))
                : RequestObjectRefusal::UnknownKey,
        );
        // The old set is read and kept; a minute later the client has rotated.
        $this->keySets->current(JwksUri::fromString(self::JWKS_URI));
        $this->clock->advance(60);
        $this->keySets->publish(self::JWKS_URI, RequestObjectSigner::es256('new')->jwks()->toJson());

        $parameters = ($this->read)(self::outer(), self::publishingClient(), self::ADDRESS);

        self::assertSame('inner', $parameters->get('state'));
        self::assertCount(2, $this->verifier->keys, 'Verified with the old set, then the new one.');
    }

    /** Within the minute, a made-up `kid` costs nothing more: the set is not read again. */
    public function testAnUnknownKeyWithinTheMinuteIsRefusedWithoutReadingAgain(): void
    {
        $this->keySets->publish(self::JWKS_URI, RequestObjectSigner::es256('old')->jwks()->toJson());
        $this->verifier->answer(RequestObjectRefusal::UnknownKey);

        $this->assertRefused(RequestObjectRefusal::UnknownKey, self::outer(), self::publishingClient());
        self::assertSame(1, $this->keySets->fetches);
    }

    /** RFC 9101 §6.1: a JWE is opened, and the signed object inside is what the verifier reads. */
    public function testAnEncryptedObjectIsOpenedAndTheSignedObjectInsideRead(): void
    {
        $parameters = ($this->read)(self::outer(['request' => self::JWE]), self::client(), self::ADDRESS);

        self::assertSame([self::JWE], $this->decrypter->opened);
        self::assertSame(['inner.signed.object'], $this->verifier->objects);
        self::assertSame('inner', $parameters->get('state'));
    }

    public function testAJweIsOpenedWithAnyAcceptedAlgorithmWhenTheClientDeclaredNone(): void
    {
        ($this->read)(self::outer(['request' => self::JWE]), self::client(), self::ADDRESS);

        self::assertSame(EncryptionAlgorithm::cases(), $this->decrypter->algorithms);
        self::assertSame(ContentEncryption::cases(), $this->decrypter->encryptions);
    }

    /** OpenID Connect Dynamic Client Registration §2: what the client declared, and nothing else. */
    public function testAJweIsOpenedWithTheAlgorithmsTheClientDeclared(): void
    {
        $client = self::client()->withRequestObjectEncryption(
            RequestObjectEncryption::of(EncryptionAlgorithm::RsaOaep256, ContentEncryption::A256Gcm),
        );

        ($this->read)(self::outer(['request' => self::JWE]), $client, self::ADDRESS);

        self::assertSame([EncryptionAlgorithm::RsaOaep256], $this->decrypter->algorithms);
        self::assertSame([ContentEncryption::A256Gcm], $this->decrypter->encryptions);
    }

    public function testAJweThatDoesNotOpenIsRefusedAndCountedAgainstTheAddress(): void
    {
        $this->decrypter = new FakeRequestObjectDecrypter(RequestObjectRefusal::Decryption);
        $this->read = $this->reader();

        $this->assertRefused(RequestObjectRefusal::Decryption, self::outer(['request' => self::JWE]), self::client());

        self::assertSame([], $this->verifier->objects, 'Nothing reaches the verifier.');
        self::assertFalse($this->throttle->isThrottled(self::ADDRESS));
        $this->throttle->recordFailure(self::ADDRESS);
        $this->throttle->recordFailure(self::ADDRESS);
        self::assertTrue($this->throttle->isThrottled(self::ADDRESS), 'The refusal counted once.');
    }

    /** Anybody can encrypt a badly signed object to the public key: that refusal costs a key operation too. */
    public function testAnOpenedObjectThatDoesNotStandCountsAgainstTheAddress(): void
    {
        $this->verifier->answer(RequestObjectRefusal::BadSignature);

        foreach (range(1, 3) as $attempt) {
            $this->assertRefused(
                RequestObjectRefusal::BadSignature,
                self::outer(['request' => self::JWE]),
                self::client(),
            );
        }

        self::assertTrue($this->throttle->isThrottled(self::ADDRESS));
    }

    /** A signed object costs no key operation, and is never counted. */
    public function testASignedObjectThatDoesNotStandIsNotCounted(): void
    {
        $this->verifier->answer(RequestObjectRefusal::BadSignature);

        foreach (range(1, 3) as $attempt) {
            $this->assertRefused(RequestObjectRefusal::BadSignature, self::outer(), self::client());
        }

        self::assertFalse($this->throttle->isThrottled(self::ADDRESS));
    }

    public function testAJweHoldingNoSignedObjectIsRefusedAsUnsigned(): void
    {
        $this->decrypter = new FakeRequestObjectDecrypter(RequestObjectRefusal::Unsigned);
        $this->read = $this->reader();

        $this->assertRefused(RequestObjectRefusal::Unsigned, self::outer(['request' => self::JWE]), self::client());
    }

    /** No key operation past the throttle: a forger's JWEs stop costing anything (design §7). */
    public function testAJweFromAThrottledAddressIsNotOpened(): void
    {
        foreach (range(1, 3) as $failure) {
            $this->throttle->recordFailure(self::ADDRESS);
        }

        $this->assertRefused(RequestObjectRefusal::Throttled, self::outer(['request' => self::JWE]), self::client());

        self::assertSame([], $this->decrypter->opened);
        ($this->read)(self::outer(), self::client(), self::ADDRESS);
        self::assertCount(1, $this->verifier->objects, 'A signed object is not throttled: it costs no key.');
    }

    private function reader(): ReadRequestObject
    {
        return new ReadRequestObject(
            $this->verifier,
            $this->clock,
            FixedHosts::system(),
            $this->keySets,
            $this->decrypter,
            $this->throttle,
        );
    }

    private function assertRefused(RequestObjectRefusal $reason, RequestParameters $request, Client $client): void
    {
        try {
            ($this->read)($request, $client, self::ADDRESS);
            self::fail('Expected a refusal.');
        } catch (OAuth2Error $error) {
            self::assertSame(ErrorCode::InvalidRequestObject, $error->error);
            self::assertSame('The request object is invalid.', $error->description, 'One answer for every reason.');
            self::assertSame($reason->value, $error->reason);
        }
    }

    /**
     * @param array<string, string> $with
     */
    private static function outer(array $with = []): RequestParameters
    {
        return RequestParameters::fromMap($with + ['client_id' => 'app', 'request' => 'a.b.c']);
    }

    /** @return array<string, mixed> */
    private static function claims(DateTimeImmutable $now): array
    {
        return RequestObjectSigner::claims('app', self::ISSUER, [
            'response_type' => 'code',
            'redirect_uri' => 'https://app.test/cb',
            'state' => 'inner',
        ], $now->getTimestamp());
    }

    private static function publishingClient(): Client
    {
        return self::client(withKeys: false)
            ->withRequestObjects(null, null, false, JwksUri::fromString(self::JWKS_URI));
    }

    private static function client(?RequestObjectAlgorithm $algorithm = null, bool $withKeys = true): Client
    {
        $keys = RequestObjectSigner::ed25519()->jwks();

        return Client::register(
            ClientId::fromString('app'),
            'App',
            ClientType::Public,
            ClientAuthMethod::None,
            null,
            [Url::fromString('https://app.test/cb')],
            [GrantType::AuthorizationCode],
            [ResponseType::Code],
            new DateTimeImmutable('2026-01-15T10:00:00Z'),
            jwks: $withKeys ? $keys : null,
            requestObjectAlgorithm: $algorithm,
        );
    }
}
