<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Account;

use Clavia\Domain\Authentication\Passkey\PasskeyRepository;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Connection\ConnectionRepository;
use Clavia\Domain\Connection\ConnectionStrategy;
use Clavia\Domain\Identity\ExternalIdentity;
use Clavia\Domain\Identity\ExternalIdentityRepository;
use Clavia\Domain\Identity\User;

/**
 * Whether an account would still have a way in after losing one (#471): the one question removing a passkey, removing
 * the password and unlinking an identity ask, each of the account it holds locked (`UserRepository::lockForChange()`),
 * so two of them are answered one after the other and never both leave nothing.
 *
 * A way in is a password on an account in a pool, a passkey while passkeys are on, or a linked identity at another
 * provider. An account of the `email` connection always has one: its address.
 */
final readonly class WaysIn
{
    /** @param PasskeyRepository|null $passkeys Null when passkeys are off: then none is a way in. */
    public function __construct(
        private ?PasskeyRepository $passkeys,
        private ExternalIdentityRepository $identities,
        private ConnectionRepository $connections,
    ) {
    }

    /** Whether the account still has a way in once one of its passkeys is gone. */
    public function remainWithoutAPasskey(User $user): bool
    {
        return $this->remain($user, password: true, passkeysGone: 1, unlinked: null);
    }

    /** Whether the account still has a way in once its password is gone. */
    public function remainWithoutThePassword(User $user): bool
    {
        return $this->remain($user, password: false, passkeysGone: 0, unlinked: null);
    }

    /** Whether the account still has a way in once its identities at this provider are unlinked. */
    public function remainWithoutIdentitiesAt(User $user, ConnectionName $provider): bool
    {
        return $this->remain($user, password: true, passkeysGone: 0, unlinked: $provider);
    }

    private function remain(User $user, bool $password, int $passkeysGone, ?ConnectionName $unlinked): bool
    {
        $connection = $this->connections->find($user->connection);
        if ($connection?->strategy === ConnectionStrategy::Passwordless) {
            return true;
        }
        if ($password && $user->passwordHash() !== null && ($connection?->isDatabase() ?? false)) {
            return true;
        }
        if ($this->passkeys !== null && $this->passkeys->countOf($user->id) - $passkeysGone > 0) {
            return true;
        }
        $kept = array_filter(
            $this->identities->ofUser($user->id),
            static fn (ExternalIdentity $identity): bool
                => $unlinked === null || ! $identity->provider->equals($unlinked),
        );

        return $kept !== [];
    }
}
