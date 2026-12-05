<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Authentication\Passkey;

use Clavia\Application\Authentication\Passkey\OfferPasskey;
use Clavia\Application\Authentication\Passkey\RecentSignIn;
use Clavia\Domain\Authentication\AuthenticationMethod as M;
use Clavia\Domain\Authentication\Passkey\CoseAlgorithm;
use Clavia\Domain\Authentication\Passkey\CosePublicKey;
use Clavia\Domain\Authentication\Passkey\CredentialId;
use Clavia\Domain\Authentication\Passkey\Passkey;
use Clavia\Domain\Authentication\Passkey\PasskeyId;
use Clavia\Domain\Authentication\Passkey\PasskeyName;
use Clavia\Domain\Authentication\PasskeySetup;
use Clavia\Domain\Authentication\Session;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Connection\Connection;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Connection\ConnectionStrategy;
use Clavia\Domain\Identity\User;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\SecretGenerator;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryAttemptCounter;
use ClaviaTest\Support\Fake\InMemoryConnectionRepository;
use ClaviaTest\Support\Fake\InMemoryLoginStateStore;
use ClaviaTest\Support\Fake\InMemoryPasskeyRepository;
use ClaviaTest\Support\Fake\InMemoryUserRepository;
use ClaviaTest\Support\Fake\SeededRandomSource;
use PHPUnit\Framework\TestCase;

/**
 * Offering a passkey after a sign-in without one (docs/design/passkey-policies.md §5.4): every
 * condition, and once per interval.
 */
final class OfferPasskeyTest extends TestCase
{
    private FrozenClock $clock;
    private InMemoryUserRepository $users;
    private InMemoryConnectionRepository $connections;
    private InMemoryPasskeyRepository $passkeys;
    private InMemoryAttemptCounter $offers;
    private InMemoryLoginStateStore $loginStates;
    private User $user;

    #[\Override]
    protected function setUp(): void
    {
        $this->clock = new FrozenClock();
        $this->users = new InMemoryUserRepository();
        $this->connections = new InMemoryConnectionRepository();
        $this->passkeys = new InMemoryPasskeyRepository();
        $this->offers = new InMemoryAttemptCounter($this->clock);
        $this->loginStates = new InMemoryLoginStateStore($this->clock);
        $this->connections->save($this->pool(offers: true));
        $this->user = User::register(
            UserId::generate(new SeededRandomSource(2)),
            'ada@example.com',
            '$hash$',
            $this->clock->now(),
        );
        $this->users->save($this->user);
    }

    public function testAPasswordSignInThroughAPoolThatOffersIsOfferedOnceAndTheRequestHeld(): void
    {
        $offer = $this->offer();
        $session = $this->session();

        self::assertTrue($offer->isDue($session));
        $handle = $offer->hold($session, '/oauth2/authorize?client_id=spa', ClientId::fromString('spa'));
        $held = $this->loginStates->get($handle);
        self::assertNotNull($held);
        self::assertSame('/oauth2/authorize?client_id=spa', $held->nextUrl);
        self::assertSame(PasskeySetup::Offered, $held->passkeySetup);

        // Counted when decided: the resumed request, and the next sign-ins within the interval, pass.
        self::assertFalse($offer->isDue($session));
        $this->clock->advance(29 * 86400);
        self::assertFalse($offer->isDue($this->session()));
        $this->clock->advance(86400);
        self::assertTrue($offer->isDue($this->session()));
    }

    public function testAPoolThatDoesNotOfferOffersNothing(): void
    {
        $this->connections->save($this->pool(offers: false));

        self::assertFalse($this->offer()->isDue($this->session()));
    }

    public function testNothingIsOfferedAfterAPasskeySignInOrToAnAccountHoldingOne(): void
    {
        self::assertFalse($this->offer()->isDue($this->session([M::SoftwareKey, M::MultipleFactors])));
        self::assertFalse($this->offer()->isDue($this->session([M::Password, M::HardwareKey, M::MultipleFactors])));

        $this->passkeys->save($this->passkey());
        self::assertFalse($this->offer()->isDue($this->session()));
    }

    public function testASignInTooLongAgoIsNotOffered(): void
    {
        $session = $this->session();
        $this->clock->advance(601);

        self::assertFalse($this->offer()->isDue($session));
    }

    public function testASessionThroughAnotherConnectionIsNotOffered(): void
    {
        // Signed in through Google to an account of the pool: protected there, not asked here.
        self::assertFalse($this->offer()->isDue($this->session(through: ConnectionName::fromString('google'))));
    }

    public function testWithPasskeysOffOrADeactivatedAccountNothingIsOffered(): void
    {
        self::assertFalse($this->offer(passkeysOn: false)->isDue($this->session()));

        $this->user->deactivate($this->clock->now());
        $this->users->save($this->user);
        self::assertFalse($this->offer()->isDue($this->session()));
    }

    public function testOnlyAPoolOrTheEmailConnectionMayOffer(): void
    {
        self::assertTrue(Connection::reconstitute(
            ConnectionName::email(),
            'Email',
            ConnectionStrategy::Passwordless,
            true,
            false,
            null,
            $this->clock->now(),
            offersPasskeys: true,
        )->offersPasskeys);

        $this->expectException(InvalidValue::class);
        Connection::reconstitute(
            ConnectionName::fromString('google'),
            'Google',
            ConnectionStrategy::Social,
            true,
            false,
            null,
            $this->clock->now(),
            offersPasskeys: true,
        );
    }

    private function offer(bool $passkeysOn = true): OfferPasskey
    {
        return new OfferPasskey(
            $this->users,
            $this->connections,
            $passkeysOn ? $this->passkeys : null,
            new RecentSignIn($this->clock, 600),
            $this->offers,
            $this->loginStates,
            new SecretGenerator(new SeededRandomSource(5)),
            30,
        );
    }

    private function pool(bool $offers): Connection
    {
        return Connection::pool(
            ConnectionName::defaultPool(),
            'Pool',
            true,
            false,
            $this->clock->now(),
            offersPasskeys: $offers,
        );
    }

    /**
     * @param list<M> $methods
     */
    private function session(array $methods = [M::Password], ?ConnectionName $through = null): Session
    {
        return Session::establish(
            $this->user->id,
            $methods,
            $through ?? ConnectionName::defaultPool(),
            'sid',
            $this->clock->now(),
            86400,
        );
    }

    private function passkey(): Passkey
    {
        return Passkey::register(
            PasskeyId::generate(new SeededRandomSource(9)),
            $this->user->id,
            CredentialId::fromBytes(hash('sha256', 'key', true)),
            CosePublicKey::fromBytes('key'),
            CoseAlgorithm::ES256,
            0,
            [],
            null,
            false,
            false,
            PasskeyName::fromString('Laptop'),
            $this->clock->now(),
        );
    }
}
