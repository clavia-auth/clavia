<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Authentication\Account;

use Clavia\Application\Authentication\Account\PasswordRemoval;
use Clavia\Application\Authentication\Account\PasswordRemovalRule;
use Clavia\Application\Authentication\Account\RemovePassword;
use Clavia\Application\Authentication\Account\WaysIn;
use Clavia\Application\Authentication\Mfa\TotpSeeds;
use Clavia\Application\Authentication\Passkey\RecentSignIn;
use Clavia\Application\Authentication\Passkey\SignInAgain;
use Clavia\Domain\Authentication\AuthenticationMethod as M;
use Clavia\Domain\Authentication\Mfa\MfaFactor;
use Clavia\Domain\Authentication\Mfa\Totp;
use Clavia\Domain\Authentication\Mfa\TotpSecret;
use Clavia\Domain\Authentication\Passkey\CoseAlgorithm;
use Clavia\Domain\Authentication\Passkey\CosePublicKey;
use Clavia\Domain\Authentication\Passkey\CredentialId;
use Clavia\Domain\Authentication\Passkey\Passkey;
use Clavia\Domain\Authentication\Passkey\PasskeyId;
use Clavia\Domain\Authentication\Passkey\PasskeyName;
use Clavia\Domain\Authentication\Session;
use Clavia\Domain\Connection\Connection;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Identity\Event\PasswordRemoved;
use Clavia\Domain\Identity\User;
use Clavia\Domain\Identity\UserId;
use ClaviaTest\Support\Fake\FakeSecretCipher;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryConnectionRepository;
use ClaviaTest\Support\Fake\InMemoryDomainEvents;
use ClaviaTest\Support\Fake\InMemoryExternalIdentityRepository;
use ClaviaTest\Support\Fake\InMemoryMfaFactorRepository;
use ClaviaTest\Support\Fake\InMemoryPasskeyRepository;
use ClaviaTest\Support\Fake\InMemoryTransactionManager;
use ClaviaTest\Support\Fake\InMemoryUserRepository;
use ClaviaTest\Support\Fake\SeededRandomSource;
use LogicException;
use PHPUnit\Framework\TestCase;

/**
 * Removing a password (docs/design/passkey-policies.md §5.5): who may, and from which session.
 */
final class RemovePasswordTest extends TestCase
{
    private FrozenClock $clock;
    private InMemoryUserRepository $users;
    private InMemoryPasskeyRepository $passkeys;
    private InMemoryMfaFactorRepository $factors;
    private InMemoryConnectionRepository $connections;
    private InMemoryDomainEvents $events;
    private User $user;

    #[\Override]
    protected function setUp(): void
    {
        $this->clock = new FrozenClock();
        $this->users = new InMemoryUserRepository();
        $this->passkeys = new InMemoryPasskeyRepository();
        $this->factors = new InMemoryMfaFactorRepository(new InMemoryTransactionManager());
        $this->connections = new InMemoryConnectionRepository();
        $this->connections->save(
            Connection::pool(ConnectionName::defaultPool(), 'Pool', true, false, $this->clock->now()),
        );
        $this->events = new InMemoryDomainEvents();
        $this->user = User::register(
            UserId::generate(new SeededRandomSource(2)),
            'ada@example.com',
            '$hash$',
            $this->clock->now(),
        );
        $this->users->save($this->user);
        $this->passkeys->save($this->passkey());
    }

    public function testASessionThatSignedInWithAPasskeyAloneRemovesThePassword(): void
    {
        $outcome = $this->remove()($this->session([M::SoftwareKey, M::MultipleFactors]));

        self::assertSame(PasswordRemoval::Removed, $outcome);
        self::assertNull($this->users->find($this->user->id)?->passwordHash());
        self::assertCount(1, $this->events->ofType(PasswordRemoved::class));
    }

    public function testAnAccountDeactivatedMeanwhileKeepsItsPasswordAndStaysDeactivated(): void
    {
        // An operator deactivates the account after the rule was first asked, before the password goes.
        $this->users->beforeLock = function (): void {
            $account = $this->users->find($this->user->id);
            self::assertNotNull($account);
            $account->deactivate($this->clock->now());
            $this->users->save($account);
        };

        $outcome = $this->remove()($this->session([M::SoftwareKey, M::MultipleFactors]));

        self::assertSame(PasswordRemoval::Kept, $outcome);
        $stored = $this->users->find($this->user->id);
        self::assertFalse($stored?->isActive(), 'The deactivation was undone.');
        self::assertSame('$hash$', $stored?->passwordHash());
        self::assertSame([], $this->events->ofType(PasswordRemoved::class));
    }

    public function testAPasswordSetMeanwhileIsKept(): void
    {
        // A reset lands after the person asked to do without the password they had.
        $this->users->beforeLock = function (): void {
            $account = $this->users->find($this->user->id);
            self::assertNotNull($account);
            $account->changePassword('$reset$', $this->clock->now());
            $this->users->save($account);
        };

        $outcome = $this->remove()($this->session([M::SoftwareKey, M::MultipleFactors]));

        self::assertSame(PasswordRemoval::Kept, $outcome);
        self::assertSame('$reset$', $this->users->find($this->user->id)?->passwordHash());
        self::assertSame([], $this->events->ofType(PasswordRemoved::class));
    }

    public function testASessionThatTypedThePasswordSignsInAgain(): void
    {
        self::assertInstanceOf(SignInAgain::class, $this->remove()($this->session([M::Password])));
        self::assertInstanceOf(
            SignInAgain::class,
            $this->remove()($this->session([M::Password, M::HardwareKey, M::MultipleFactors])),
            'Even with a passkey after it.',
        );
        self::assertNotNull($this->users->find($this->user->id)?->passwordHash());
        self::assertSame([], $this->events->ofType(PasswordRemoved::class));
    }

    public function testASignInTooLongAgoSignsInAgain(): void
    {
        $session = $this->session([M::HardwareKey, M::MultipleFactors]);
        $this->clock->advance(601);

        self::assertInstanceOf(SignInAgain::class, $this->remove()($session));
    }

    public function testWithoutAPasskeyOrOutsideAPoolOrWithPasskeysOffThePasswordIsKept(): void
    {
        $session = $this->session([M::SoftwareKey, M::MultipleFactors]);

        self::assertSame(PasswordRemoval::Kept, $this->remove(passkeysOn: false)($session));
        $this->passkeys->delete($this->passkey()->id);
        self::assertSame(PasswordRemoval::Kept, $this->remove()($session));
        self::assertNotNull($this->users->find($this->user->id)?->passwordHash());
    }

    public function testAnAccountOfAnotherKindOfConnectionKeepsIt(): void
    {
        $this->connections->delete(ConnectionName::defaultPool());

        self::assertFalse($this->rule()->allows($this->user));
    }

    public function testWhereAPasskeyIsOneFactorTheAppMustBeThereToo(): void
    {
        self::assertFalse($this->rule(satisfiesMfa: false)->allows($this->user));

        $this->app();

        self::assertTrue($this->rule(satisfiesMfa: false)->allows($this->user));
    }

    public function testAnAccountWithNoPasswordHasNothingToRemove(): void
    {
        $this->user->removePassword($this->clock->now());
        $this->users->save($this->user);

        self::assertFalse($this->rule()->allows($this->user));
        $this->expectException(LogicException::class);
        $this->user->removePassword($this->clock->now());
    }

    private function rule(bool $passkeysOn = true, bool $satisfiesMfa = true): PasswordRemovalRule
    {
        return new PasswordRemovalRule(
            $passkeysOn ? $this->passkeys : null,
            $this->factors,
            $this->connections,
            $satisfiesMfa,
            new WaysIn(
                $passkeysOn ? $this->passkeys : null,
                new InMemoryExternalIdentityRepository(),
                $this->connections,
            ),
        );
    }

    private function remove(bool $passkeysOn = true): RemovePassword
    {
        return new RemovePassword(
            $this->users,
            $this->rule($passkeysOn),
            new RecentSignIn($this->clock, 600),
            new InMemoryTransactionManager(),
            $this->events,
            $this->clock,
        );
    }

    /**
     * @param list<M> $methods
     */
    private function session(array $methods): Session
    {
        return Session::establish(
            $this->user->id,
            $methods,
            ConnectionName::defaultPool(),
            'sid',
            $this->clock->now(),
            86400,
        );
    }

    private function app(): void
    {
        $secret = TotpSecret::generate(new SeededRandomSource(3));
        $now = $this->clock->now();
        $seeds = new TotpSeeds(new FakeSecretCipher(), 'Clavia');
        $factor = MfaFactor::stage($this->user->id, $seeds->seal($this->user->id, $secret), $now);
        self::assertTrue($factor->accept($secret, Totp::codeAt($secret, $now), $now));
        $factor->confirm($now);
        $this->factors->save($factor);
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
