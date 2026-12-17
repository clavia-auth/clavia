<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Oidc;

use Clavia\Application\Event\EventSubscriber;
use Clavia\Domain\Authentication\AuthenticationMethod;
use Clavia\Domain\Authentication\Event\SessionEndReason;
use Clavia\Domain\Authentication\Event\SessionsEnded;
use Clavia\Domain\Authentication\Session;
use Clavia\Domain\Client\BackChannelLogout;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Oidc\LogoutTokenClaims;
use Clavia\Domain\Shared\Base64Url;
use Clavia\Domain\Shared\Url;
use Clavia\Domain\Tenancy\CustomDomainName;
use ClaviaTest\Support\BackChannelLogouts;
use ClaviaTest\Support\Clients;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryClientRepository;
use ClaviaTest\Support\Fake\InMemoryDomainEvents;
use ClaviaTest\Support\Fake\SeededRandomSource;
use PHPUnit\Framework\TestCase;

final class BackChannelLogoutTest extends TestCase
{
    private const string URI = 'https://app.example/backchannel';

    private FrozenClock $clock;
    private InMemoryClientRepository $clients;

    #[\Override]
    protected function setUp(): void
    {
        $this->clock = new FrozenClock('2026-01-15T10:00:00Z');
        $this->clients = new InMemoryClientRepository();
        $this->clients->save(
            Clients::public('spa')->withBackChannelLogout(new BackChannelLogout(Url::fromString(self::URI))),
        );
        $this->clients->save(Clients::public('quiet'));
    }

    public function testNothingIsSentBeforeTheResponseAndOneTokenPerApplicationAfter(): void
    {
        [$backChannel, $tasks, $delivery] = BackChannelLogouts::for($this->clients, $this->clock);

        self::end($backChannel, $this->session('spa', 'quiet', 'deleted'), $this->session());

        self::assertCount(0, $delivery->delivered, 'Deferred until after the response.');
        self::assertSame(3, $tasks->count(), 'One task per application.');
        $tasks->run();
        $delivered = $delivery->delivered;
        self::assertCount(1, $delivered, 'Only the application that asked to be told.');
        self::assertSame('spa', $delivered[0]['client'] ?? null);
        self::assertSame(self::URI, $delivered[0]['uri'] ?? null);
    }

    public function testTheTokenIsALogoutTokenForThatApplicationAndSession(): void
    {
        [$backChannel, $tasks, $delivery] = BackChannelLogouts::for($this->clients, $this->clock);
        $session = $this->session('spa');

        self::end($backChannel, $session);
        $tasks->run();

        $parts = explode('.', $delivery->delivered[0]['token'] ?? '');
        self::assertCount(3, $parts);
        $encodedHeader = $parts[0];
        $encodedClaims = $parts[1] ?? '';
        /** @var mixed $header */
        $header = json_decode(Base64Url::decode($encodedHeader), true, flags: JSON_THROW_ON_ERROR);
        /** @var mixed $claims */
        $claims = json_decode(Base64Url::decode($encodedClaims), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($header);
        self::assertIsArray($claims);
        self::assertSame('logout+jwt', $header['typ'] ?? null);
        self::assertSame(BackChannelLogouts::ISSUER, $claims['iss'] ?? null);
        self::assertSame('spa', $claims['aud'] ?? null);
        self::assertSame($session->userId->value, $claims['sub'] ?? null);
        self::assertSame('sid-1', $claims['sid'] ?? null);
        self::assertSame($this->clock->now()->getTimestamp(), $claims['iat'] ?? null);
        self::assertSame($this->clock->now()->getTimestamp() + 120, $claims['exp'] ?? null);
        self::assertSame([LogoutTokenClaims::EVENT => []], $claims['events'] ?? null);
        self::assertArrayNotHasKey('nonce', $claims);
    }

    /**
     * docs/design/multi-tenancy-organisations.md §10, question 1: a session made on a custom domain is told to its
     * applications by that domain's issuer, which they know, wherever it ended (here the system tenant's own host).
     */
    public function testASessionMadeOnACustomDomainIsToldByItsIssuer(): void
    {
        [$backChannel, $tasks, $delivery] = BackChannelLogouts::for($this->clients, $this->clock);
        $session = Session::reconstitute(
            UserId::generate(new SeededRandomSource(4)),
            $this->clock->now()->modify('-1 hour'),
            $this->clock->now()->modify('+1 hour'),
            [AuthenticationMethod::Password],
            'sid-1',
            ConnectionName::defaultPool(),
            [ClientId::fromString('spa')],
            CustomDomainName::fromString('login.acme.example'),
        );

        self::end($backChannel, $session);
        $tasks->run();

        $claims = explode('.', $delivery->delivered[0]['token'] ?? '')[1] ?? '';
        /** @var mixed $decoded */
        $decoded = json_decode(Base64Url::decode($claims), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertSame('https://login.acme.example', $decoded['iss'] ?? null);
    }

    public function testItActsOnSessionsEndedAndNothingElse(): void
    {
        [$backChannel] = BackChannelLogouts::for($this->clients, $this->clock);

        self::assertSame([SessionsEnded::class], array_keys($backChannel->subscriptions()));
    }

    /** End the sessions as a use case does: by saying so. */
    private static function end(EventSubscriber $backChannel, Session ...$sessions): void
    {
        (new InMemoryDomainEvents($backChannel))->dispatch(new SessionsEnded(
            SessionEndReason::SignedOut,
            array_values($sessions),
        ));
    }

    private function session(string ...$clients): Session
    {
        return Session::reconstitute(
            UserId::generate(new SeededRandomSource(4)),
            $this->clock->now()->modify('-1 hour'),
            $this->clock->now()->modify('+1 hour'),
            [AuthenticationMethod::Password],
            'sid-1',
            ConnectionName::defaultPool(),
            array_values(array_map(ClientId::fromString(...), $clients)),
        );
    }
}
