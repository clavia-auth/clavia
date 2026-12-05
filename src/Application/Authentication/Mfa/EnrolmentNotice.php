<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Mfa;

use Clavia\Application\Authentication\Account\SendAccountLink;
use Clavia\Application\Port\LoginStateStore;
use Clavia\Domain\Authentication\PasskeySetup;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Shared\Language;

/**
 * Tell the owner that a passkey was made on the way to an application
 * (docs/design/passkey-policies.md §7, docs/design/mfa-policies.md §7).
 *
 * Making a passkey on the way can start from one factor: whoever holds the password of an
 * account with no second factor can make their own. The notice is the one signal the owner gets
 * when someone else did. Only on the way (a live held request), where that can happen: a passkey
 * added from the account pages follows a sign-in that gave every factor the account holds. And
 * only to a verified address: an unverified one may be a stranger's mailbox.
 *
 * Sent once the passkey is saved, never inside its transaction: a passkey that was not kept is
 * not announced, and mail that cannot be sent does not undo one that was.
 */
final readonly class EnrolmentNotice
{
    public function __construct(
        private LoginStateStore $loginStates,
        private UserRepository $users,
        private SendAccountLink $mail,
    ) {
    }

    /**
     * @param string|null   $heldRequest The handle the page that made the passkey carried, if any.
     * @param Language|null $language    The page's language: what the notice is in.
     */
    public function passkeyMade(
        UserId $userId,
        #[\SensitiveParameter] ?string $heldRequest,
        ?Language $language = null,
    ): void {
        $held = $heldRequest === null || $heldRequest === '' ? null : $this->loginStates->get($heldRequest);
        // An offer accepted (§5.4) gives nothing the account's own passkey page would not, which mails
        // nothing either: the notice is for a passkey a request demanded.
        if ($held === null || $held->passkeySetup === PasskeySetup::Offered) {
            return;
        }
        $user = $this->users->find($userId);
        if ($user === null || ! $user->isEmailVerified()) {
            return;
        }

        $this->mail->passkeyAdded($user->email, $language);
    }
}
