<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Authentication\Account;

use Clavia\Application\Authentication\Account\AccountLinkRefused;
use Clavia\Application\Authentication\Account\ConfirmEmail;
use Clavia\Application\Authentication\Account\EmailConfirmed;
use Clavia\Application\Authentication\Account\PasswordChanged;
use Clavia\Application\Authentication\Account\PasswordRejected;
use Clavia\Application\Authentication\Account\PasswordScreen;
use Clavia\Application\Authentication\Account\ResetPassword;
use Clavia\Application\Authentication\Sessions;
use Clavia\Domain\Identity\AccountLink;
use Clavia\Domain\Identity\User;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Shared\SecretGenerator;
use ClaviaTest\Support\Fake\FakeBreachedPasswords;
use ClaviaTest\Support\Fake\FakePasswordHasher;
use ClaviaTest\Support\Fake\FixedHosts;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryAccountLinkStore;
use ClaviaTest\Support\Fake\InMemoryDomainEvents;
use ClaviaTest\Support\Fake\InMemoryLoginStateStore;
use ClaviaTest\Support\Fake\InMemorySessionStore;
use ClaviaTest\Support\Fake\InMemoryTransactionManager;
use ClaviaTest\Support\Fake\InMemoryUserRepository;
use ClaviaTest\Support\Fake\SeededRandomSource;
use PHPUnit\Framework\TestCase;

/**
 * An emailed link changes the account as it is when the change is made, never the copy read when the link was
 * claimed: whatever killed the link in between (a deactivation, a new address, a new password) refuses it, and is
 * kept.
 */
final class AccountLinkChangesTest extends TestCase
{
    private const string TOKEN = 'a-link-token-mailed-to-the-account-holder-0';

    private FrozenClock $clock;
    private InMemoryUserRepository $users;
    private InMemoryAccountLinkStore $links;
    private FakePasswordHasher $hasher;
    private InMemoryTransactionManager $transactions;
    private User $user;

    #[\Override]
    protected function setUp(): void
    {
        $this->clock = new FrozenClock();
        $this->transactions = new InMemoryTransactionManager();
        $this->users = new InMemoryUserRepository($this->transactions);
        $this->links = new InMemoryAccountLinkStore($this->clock);
        $this->hasher = new FakePasswordHasher();
        $this->user = User::register(
            UserId::generate(new SeededRandomSource(2)),
            'ada@example.com',
            $this->hasher->hash('the old password, forgotten'),
            $this->clock->now(),
        );
        $this->users->save($this->user);
    }

    public function testAResetIsRefusedWhenTheAccountWasDeactivatedMeanwhile(): void
    {
        $this->links->open(self::TOKEN, AccountLink::resetPassword($this->user, null), 3600);
        $before = $this->user->passwordHash();
        $this->users->beforeLock = $this->deactivate(...);

        $outcome = $this->reset();

        self::assertInstanceOf(AccountLinkRefused::class, $outcome, 'A deactivated account takes no link.');
        $stored = $this->users->find($this->user->id);
        self::assertFalse($stored?->isActive(), 'The deactivation was undone.');
        self::assertSame($before, $stored?->passwordHash());
    }

    public function testAResetIsRefusedWhenThePasswordChangedMeanwhile(): void
    {
        $this->links->open(self::TOKEN, AccountLink::resetPassword($this->user, null), 3600);
        $chosen = $this->hasher->hash('chosen by an operator meanwhile');
        $this->users->beforeLock = function () use ($chosen): void {
            $account = $this->users->find($this->user->id);
            self::assertNotNull($account);
            $account->changePassword($chosen, $this->clock->now());
            $this->users->save($account);
        };

        $outcome = $this->reset();

        self::assertInstanceOf(AccountLinkRefused::class, $outcome);
        self::assertSame($chosen, $this->users->find($this->user->id)?->passwordHash(), 'The new password was undone.');
    }

    public function testAConfirmationIsRefusedWhenTheAccountWasDeactivatedMeanwhile(): void
    {
        $this->links->open(self::TOKEN, AccountLink::verifyEmail($this->user, null), 3600);
        $this->users->beforeLock = $this->deactivate(...);

        $outcome = $this->confirm();

        self::assertInstanceOf(AccountLinkRefused::class, $outcome, 'A deactivated account takes no link.');
        $stored = $this->users->find($this->user->id);
        self::assertFalse($stored?->isActive(), 'The deactivation was undone.');
        self::assertFalse($stored?->isEmailVerified());
    }

    public function testAConfirmationIsRefusedWhenTheAddressChangedMeanwhile(): void
    {
        $this->links->open(self::TOKEN, AccountLink::verifyEmail($this->user, null), 3600);
        $this->users->beforeLock = function (): void {
            $account = $this->users->find($this->user->id);
            self::assertNotNull($account);
            $account->changeEmail('grace@example.com', $this->clock->now());
            $this->users->save($account);
        };

        $outcome = $this->confirm();

        self::assertInstanceOf(AccountLinkRefused::class, $outcome);
        $stored = $this->users->find($this->user->id);
        self::assertSame('grace@example.com', $stored?->email, 'The change of address was undone.');
        self::assertFalse($stored?->isEmailVerified(), 'An address nobody proved was marked verified.');
    }

    private function deactivate(): void
    {
        $account = $this->users->find($this->user->id);
        self::assertNotNull($account);
        $account->deactivate($this->clock->now());
        $this->users->save($account);
    }

    private function reset(): PasswordChanged|AccountLinkRefused|PasswordRejected
    {
        return new ResetPassword(
            $this->links,
            $this->users,
            $this->hasher,
            new PasswordScreen(new FakeBreachedPasswords()),
            new Sessions(
                new InMemorySessionStore($this->clock),
                new SecretGenerator(new SeededRandomSource(3)),
                $this->clock,
                28800,
                604800,
                new InMemoryDomainEvents(),
                FixedHosts::system(),
            ),
            new InMemoryLoginStateStore($this->clock),
            $this->transactions,
            new InMemoryDomainEvents(),
            $this->clock,
        )(self::TOKEN, 'a new password, long enough');
    }

    private function confirm(): EmailConfirmed|AccountLinkRefused
    {
        return new ConfirmEmail(
            $this->links,
            $this->users,
            new InMemoryLoginStateStore($this->clock),
            $this->transactions,
            new InMemoryDomainEvents(),
            $this->clock,
        )(self::TOKEN);
    }
}
