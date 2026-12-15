<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Users;

use Clavia\Application\Authentication\Account\PasswordScreen;
use Clavia\Application\Authentication\SignOutEverywhere;
use Clavia\Application\Management\NotFound;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\PasswordHasher;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Authentication\Mfa\MfaFactorRepository;
use Clavia\Domain\Authentication\Passkey\PasskeyRepository;
use Clavia\Domain\Identity\Event\UserChanged;
use Clavia\Domain\Identity\User;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\InvalidValue;

/**
 * `PATCH /api/v1/users/{user_id}`.
 *
 * A new address is unverified unless the same request says otherwise. A new password is
 * screened ({@see PasswordScreen}) like one a person chooses. Deactivating an
 * account takes effect on its next request: sessions and tokens are re-checked against
 * the account wherever they are used.
 */
final readonly class UpdateUser
{
    public function __construct(
        private UserRepository $users,
        private PasswordHasher $hasher,
        private PasswordScreen $passwords,
        private Clock $clock,
        private MfaFactorRepository $factors,
        private PasskeyRepository $passkeys,
        private SignOutEverywhere $signOut,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /**
     * @throws NotFound
     * @throws InvalidValue  When a new value is not acceptable.
     * @throws AlreadyExists When another account uses the new address.
     */
    public function __invoke(UserId $id, UserChanges $changes): ManagedUser
    {
        $this->users->find($id) ?? throw NotFound::of('user');
        // Screened and hashed before the transaction, so no row stays locked through PBKDF2.
        $passwordHash = $changes->password === null
            ? null
            : $this->hasher->hash($this->passwords->accept($changes->password));

        [$user, $deactivated] = $this->transactions->transactional(
            fn (): array => $this->change($id, $changes, $passwordHash),
        );
        // A deactivated account is signed out everywhere, and its applications told so: its sessions live in
        // Redis, which no transaction covers, so once the change has committed.
        if ($deactivated) {
            ($this->signOut)($user->id);
        }

        return new ManagedUser(
            $user,
            $this->factors->find($id)?->isConfirmed() ?? false,
            $this->passkeys->countOf($id),
        );
    }

    /**
     * The change, made on the account as it is now, its row locked: an operator's edit never saves over what a
     * sign-in or a directory wrote meanwhile.
     *
     * @param non-empty-string|null $passwordHash
     *
     * @return array{User, bool} The account, and whether this change deactivated it.
     */
    private function change(UserId $id, UserChanges $changes, ?string $passwordHash): array
    {
        $user = $this->users->lockForChange($id) ?? throw NotFound::of('user');
        $now = $this->clock->now();

        if ($changes->email !== null) {
            $user->changeEmail($changes->email, $now);
        }
        if ($changes->emailVerified !== null) {
            $user->recordEmailVerification($changes->emailVerified, $now);
        }
        if ($passwordHash !== null) {
            $user->changePassword($passwordHash, $now);
        }
        $deactivated = $changes->isActive === false && $user->isActive();
        if ($changes->isActive === true) {
            $user->activate($now);
        } elseif ($changes->isActive === false) {
            $user->deactivate($now);
        }
        if ($changes->profile !== []) {
            $user->changeProfile(ProfileFields::apply($user->profile(), $changes->profile), $now);
        }
        if ($changes->appMetadata !== null) {
            $user->changeAppMetadata($changes->appMetadata, $now);
        }

        $this->users->save($user);
        // What changed, by field — never the password, only that it was set.
        $this->events->dispatch(new UserChanged($user->id, array_merge(
            array_keys(array_filter([
                'email' => $changes->email !== null,
                'email_verified' => $changes->emailVerified !== null,
                'has_password' => $changes->password !== null,
                'is_active' => $changes->isActive !== null,
                'app_metadata' => $changes->appMetadata !== null,
            ])),
            array_map(strval(...), array_keys($changes->profile)),
        ), $deactivated));

        return [$user, $deactivated];
    }
}
