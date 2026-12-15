<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Account;

use Clavia\Domain\Authentication\Mfa\MfaFactorRepository;
use Clavia\Domain\Authentication\Passkey\PasskeyRepository;
use Clavia\Domain\Connection\ConnectionRepository;
use Clavia\Domain\Identity\User;

/**
 * Whether an account could do without its password (docs/design/passkey-policies.md §5.5, steps 1
 * and 2): one rule for the page that offers it and the use case that does it.
 *
 * - passkeys are on, and the account is a pool's (an external connection's account has no
 *   password of its own here, and the `email` connection's never has one);
 * - it has a password, and holds a passkey;
 * - a passkey can sign it in: with `CLAVIA_PASSKEY_SATISFIES_MFA` off, a passkey is one factor,
 *   and the account's other factor must then be its authenticator app, since a passkey never
 *   answers for a passkey.
 */
final readonly class PasswordRemovalRule
{
    /**
     * @param PasskeyRepository|null $passkeys            Null when passkeys are off.
     * @param bool                   $passkeySatisfiesMfa `CLAVIA_PASSKEY_SATISFIES_MFA`.
     */
    public function __construct(
        private ?PasskeyRepository $passkeys,
        private MfaFactorRepository $factors,
        private ConnectionRepository $connections,
        private bool $passkeySatisfiesMfa,
        private WaysIn $waysIn,
    ) {
    }

    public function allows(User $user): bool
    {
        if (
            $this->passkeys === null
            || $user->passwordHash() === null
            || ! $user->isActive()
            || ! ($this->connections->find($user->connection)?->isDatabase() ?? false)
            || $this->passkeys->countOf($user->id) === 0
            || ! $this->waysIn->remainWithoutThePassword($user)
        ) {
            return false;
        }

        return $this->passkeySatisfiesMfa || ($this->factors->find($user->id)?->isConfirmed() ?? false);
    }
}
