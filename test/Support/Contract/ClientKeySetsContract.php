<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Application\Port\ClientKeySets;
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\Client\JwksUri;
use ClaviaTest\Support\RequestObjectSigner;
use PHPUnit\Framework\Attributes\Test;

/**
 * What every {@see ClientKeySets} must do (docs/design/signed-authorization-requests.md §5.5): the HTTP
 * adapter on Redis and the double. A set is read when first asked for, kept an hour, read again for a key it
 * lacks at most once a minute, and the last good one stands in while the URL fails.
 */
trait ClientKeySetsContract
{
    private const string URL = 'https://keys.client.example/jwks.json';

    abstract protected function keySets(): ClientKeySets;

    /** What the URL serves from now on: a document, or null for a URL that cannot be read. */
    abstract protected function publish(?string $document): void;

    abstract protected function advance(int $seconds): void;

    #[Test]
    public function aSetIsReadWhenFirstAskedForThenKeptForAnHour(): void
    {
        $first = RequestObjectSigner::es256('first')->jwks();
        $this->publish($first->toJson());

        self::assertSame($first->toArray(), $this->keySets()->current(self::uri())?->toArray());

        $this->publish(RequestObjectSigner::es256('second')->jwks()->toJson());
        $this->advance(ClientKeySets::CACHE_SECONDS - 1);
        self::assertSame($first->toArray(), $this->keySets()->current(self::uri())?->toArray(), 'Still fresh.');

        $this->advance(1);
        self::assertSame(['second'], self::kids($this->keySets()->current(self::uri())), 'Read again after an hour.');
    }

    /** A rotation at the client: the set is read again for a key it lacks, at most once a minute. */
    #[Test]
    public function aSetIsReadAgainOnDemandAtMostOnceAMinute(): void
    {
        $this->publish(RequestObjectSigner::es256('first')->jwks()->toJson());
        $this->keySets()->current(self::uri());
        $this->advance(ClientKeySets::MIN_SECONDS_BETWEEN_FETCHES);
        $this->publish(RequestObjectSigner::es256('rotated')->jwks()->toJson());

        self::assertSame(['rotated'], self::kids($this->keySets()->refreshed(self::uri())));
        self::assertNull($this->keySets()->refreshed(self::uri()), 'Within the minute: not read.');
        self::assertSame(['rotated'], self::kids($this->keySets()->current(self::uri())), 'The new set is kept.');

        $this->advance(ClientKeySets::MIN_SECONDS_BETWEEN_FETCHES);
        self::assertSame(['rotated'], self::kids($this->keySets()->refreshed(self::uri())));
    }

    /** The first read within a minute of a failed one is not made either. */
    #[Test]
    public function aFailedReadCountsTowardsTheBound(): void
    {
        $this->publish(null);
        self::assertNull($this->keySets()->current(self::uri()));

        $this->publish(RequestObjectSigner::es256('first')->jwks()->toJson());
        self::assertNull($this->keySets()->current(self::uri()), 'Still within the minute.');

        $this->advance(ClientKeySets::MIN_SECONDS_BETWEEN_FETCHES);
        self::assertSame(['first'], self::kids($this->keySets()->current(self::uri())));
    }

    #[Test]
    public function theLastGoodSetStandsInWhileTheUrlFails(): void
    {
        $this->publish(RequestObjectSigner::es256('first')->jwks()->toJson());
        $this->keySets()->current(self::uri());
        $this->publish(null);
        $this->advance(ClientKeySets::CACHE_SECONDS * 5);

        self::assertSame(['first'], self::kids($this->keySets()->current(self::uri())));
        $this->advance(ClientKeySets::MIN_SECONDS_BETWEEN_FETCHES);
        self::assertNull($this->keySets()->refreshed(self::uri()), 'A read that fails gives nothing.');
    }

    /** What the URL serves is held to a registered set's rules: a private key is no key set. */
    #[Test]
    public function aDocumentThatIsNoKeySetIsNotTaken(): void
    {
        $this->publish(json_encode(['keys' => [RequestObjectSigner::es256()->key->all()]], JSON_THROW_ON_ERROR));

        self::assertNull($this->keySets()->current(self::uri()));
    }

    private static function uri(): JwksUri
    {
        return JwksUri::fromString(self::URL);
    }

    /** @return list<string|null> */
    private static function kids(?ClientJwks $keys): array
    {
        self::assertNotNull($keys);

        return array_map(static fn ($key): ?string => $key->kid(), $keys->keys);
    }
}
