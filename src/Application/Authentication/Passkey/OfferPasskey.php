<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authentication\Passkey;

use Clavia\Application\Port\AttemptCounter;
use Clavia\Application\Port\AttemptSubject;
use Clavia\Application\Port\LoginStateStore;
use Clavia\Domain\Authentication\AuthenticationMethod;
use Clavia\Domain\Authentication\LoginState;
use Clavia\Domain\Authentication\Passkey\PasskeyRepository;
use Clavia\Domain\Authentication\PasskeySetup;
use Clavia\Domain\Authentication\Session;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Connection\ConnectionRepository;
use Clavia\Domain\Connection\ConnectionStrategy;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\OAuth2\UiLocales;
use Clavia\Domain\Shared\SecretGenerator;

/**
 * Whether to offer a passkey to a person who just signed in without one, and if so hold their
 * request while they decide (docs/design/passkey-policies.md §5.4). Decided by the authorization
 * endpoint, after roles and before consent; never by a sign-in page.
 *
 * Offered when every one of these holds:
 *
 * - passkeys are on (the caller has checked the request may show a page);
 * - the session came through the account's own connection, a pool or `email`, and that connection
 *   has `offer_passkeys`: an account from another provider is protected there;
 * - the session signed in recently enough to make a passkey now, and not with a passkey;
 * - the account holds none;
 * - it was not offered one within `CLAVIA_PASSKEY_OFFER_INTERVAL_DAYS`.
 *
 * The offer is counted when it is decided, so the request it resumes is not offered again, and
 * neither is the next sign-in within the interval: asking at every sign-in teaches people to
 * dismiss it. Counted per account, not per browser: synced passkeys are the common case.
 */
final readonly class OfferPasskey
{
    private const string COUNTER_PREFIX = 'passkey-offer:';

    /**
     * @param PasskeyRepository|null $passkeys     Null when passkeys are off: nothing is offered.
     * @param positive-int           $intervalDays `CLAVIA_PASSKEY_OFFER_INTERVAL_DAYS`.
     */
    public function __construct(
        private UserRepository $users,
        private ConnectionRepository $connections,
        private ?PasskeyRepository $passkeys,
        private RecentSignIn $recentSignIn,
        private AttemptCounter $offers,
        private LoginStateStore $loginStates,
        private SecretGenerator $secrets,
        private int $intervalDays,
    ) {
    }

    /**
     * Whether a passkey is to be offered to this session now. Nothing is held or counted: the
     * caller builds the request to resume only once it knows, since a pushed request is spent by it.
     */
    public function isDue(Session $session): bool
    {
        if ($this->passkeys === null || ! $this->recentSignIn->allows($session) || self::usedAPasskey($session)) {
            return false;
        }
        $user = $this->users->find($session->userId);
        if ($user === null || ! $user->isActive() || ! $user->connection->equals($session->connection)) {
            return false;
        }
        $connection = $this->connections->find($user->connection);

        return $connection !== null
            && $connection->offersPasskeys
            && ($connection->strategy === ConnectionStrategy::Database
                || $connection->strategy === ConnectionStrategy::Passwordless)
            && $this->passkeys->countOf($user->id) === 0
            && $this->offers->count(self::subject($session)) === 0;
    }

    /**
     * Offer it: counted, and the request held for the offer's page.
     *
     * @param string $nextUrl The request to resume, whatever the person decides: a local path.
     *
     * @return non-empty-string The handle of the login state holding the request.
     */
    public function hold(
        Session $session,
        string $nextUrl,
        ?ClientId $clientId,
        ?UiLocales $uiLocales = null,
    ): string {
        $this->offers->increment(self::subject($session), $this->intervalDays * 86400);

        $handle = $this->secrets->token();
        $this->loginStates->put(
            $handle,
            new LoginState($nextUrl, $clientId, $uiLocales, passkeySetup: PasskeySetup::Offered),
        );

        return $handle;
    }

    private static function subject(Session $session): AttemptSubject
    {
        return AttemptSubject::inTenant(self::COUNTER_PREFIX . $session->userId->value);
    }

    private static function usedAPasskey(Session $session): bool
    {
        return in_array(AuthenticationMethod::HardwareKey, $session->methods, true)
            || in_array(AuthenticationMethod::SoftwareKey, $session->methods, true);
    }
}
