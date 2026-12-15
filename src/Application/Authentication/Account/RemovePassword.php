<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Account;

use Clavia\Application\Authentication\Passkey\RecentSignIn;
use Clavia\Application\Authentication\Passkey\SignInAgain;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Authentication\AuthenticationMethod;
use Clavia\Domain\Authentication\Session;
use Clavia\Domain\Identity\Event\PasswordRemoved;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Shared\Clock;

/**
 * `POST /auth/password/remove`: the signed-in person removes their account's password, and signs
 * in with passkeys only from then on (docs/design/passkey-policies.md §5.5).
 *
 * In order:
 *
 * 1. and 2. the account could do without it ({@see PasswordRemovalRule}), or it is kept;
 * 3. the session signed in with a passkey, and without the password, within
 *    `CLAVIA_PASSKEY_REAUTH_WINDOW`; otherwise the person signs in again. A passkey listed is not a
 *    passkey that works: the session proves the way in that will remain. And a session that
 *    typed the password is the one thing that must not remove it (§7): whoever stole a password
 *    must not be able to take it from its owner;
 * 4. the password is removed and announced in one transaction.
 *
 * Nobody else removes a password: not an operator, not a link. Other sessions stay — this is
 * tidying, not an incident — and a reset link mailed before dies with the password it was issued
 * against. A new one gives a password back.
 */
final readonly class RemovePassword
{
    public function __construct(
        private UserRepository $users,
        private PasswordRemovalRule $rule,
        private RecentSignIn $recentSignIn,
        private TransactionManager $transactions,
        private DomainEvents $events,
        private Clock $clock,
    ) {
    }

    public function __invoke(Session $session): PasswordRemoval|SignInAgain
    {
        $user = $this->users->find($session->userId);
        if ($user === null || ! $this->rule->allows($user)) {
            return PasswordRemoval::Kept;
        }
        if (! self::signedInWithAPasskeyAlone($session) || ! $this->recentSignIn->allows($session)) {
            return new SignInAgain();
        }

        // Removed from the account as it is now, its row locked, and the rule asked again of it: a deactivation, a
        // reset or a passkey removed meanwhile is never undone by the copy read first. The password removed is the
        // one the person decided about: one set meanwhile (a reset) is kept, for them to decide about again.
        return $this->transactions->transactional(function () use ($user): PasswordRemoval {
            $current = $this->users->lockForChange($user->id);
            if (
                $current === null
                || ! $this->rule->allows($current)
                || $current->passwordHash() !== $user->passwordHash()
            ) {
                return PasswordRemoval::Kept;
            }
            $current->removePassword($this->clock->now());
            $this->users->save($current);
            $this->events->dispatch(new PasswordRemoved($current->id));

            return PasswordRemoval::Removed;
        });
    }

    private static function signedInWithAPasskeyAlone(Session $session): bool
    {
        $methods = $session->methods;

        return (in_array(AuthenticationMethod::HardwareKey, $methods, true)
                || in_array(AuthenticationMethod::SoftwareKey, $methods, true))
            && ! in_array(AuthenticationMethod::Password, $methods, true);
    }
}
