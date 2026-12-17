<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Authentication\Mfa;

use Clavia\Application\Authentication\Mfa\AskForStrongerSignIn;
use Clavia\Application\Authentication\Mfa\BeginEnrolmentOnTheWay;
use Clavia\Application\Authentication\Mfa\BeginStepUp;
use Clavia\Application\Authentication\Mfa\ReplaceLostPasskey;
use Clavia\Application\Authentication\Mfa\SecondFactors;
use Clavia\Application\Authentication\Mfa\StrongerSignIn;
use Clavia\Application\Authentication\Mfa\StrongerSignInStep;
use Clavia\Application\Authentication\Mfa\TotpSeeds;
use Clavia\Application\Authentication\Sessions;
use Clavia\Domain\Authentication\AuthenticationLevel;
use Clavia\Domain\Authentication\AuthenticationMethod as M;
use Clavia\Domain\Authentication\AuthenticationRequirement;
use Clavia\Domain\Authentication\LoginState;
use Clavia\Domain\Authentication\Mfa\MfaFactor;
use Clavia\Domain\Authentication\Mfa\RecoveryCode;
use Clavia\Domain\Authentication\Mfa\Totp;
use Clavia\Domain\Authentication\Mfa\TotpSecret;
use Clavia\Domain\Authentication\MfaChallenge;
use Clavia\Domain\Authentication\Passkey\CoseAlgorithm;
use Clavia\Domain\Authentication\Passkey\CosePublicKey;
use Clavia\Domain\Authentication\Passkey\CredentialId;
use Clavia\Domain\Authentication\Passkey\Passkey;
use Clavia\Domain\Authentication\Passkey\PasskeyId;
use Clavia\Domain\Authentication\Passkey\PasskeyName;
use Clavia\Domain\Authentication\PasskeySetup;
use Clavia\Domain\Authentication\Session;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Identity\User;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Shared\SecretGenerator;
use ClaviaTest\Support\Fake\FakeSecretCipher;
use ClaviaTest\Support\Fake\FixedHosts;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryDomainEvents;
use ClaviaTest\Support\Fake\InMemoryLoginStateStore;
use ClaviaTest\Support\Fake\InMemoryMfaChallengeStore;
use ClaviaTest\Support\Fake\InMemoryMfaFactorRepository;
use ClaviaTest\Support\Fake\InMemoryPasskeyRepository;
use ClaviaTest\Support\Fake\InMemoryRecoveryCodeRepository;
use ClaviaTest\Support\Fake\InMemorySessionStore;
use ClaviaTest\Support\Fake\InMemoryTransactionManager;
use ClaviaTest\Support\Fake\InMemoryUserRepository;
use ClaviaTest\Support\Fake\SeededRandomSource;
use PHPUnit\Framework\TestCase;

/**
 * What a signed-in person is asked for when a request wants more than their session has
 * (docs/design/mfa-policies.md §5.1, §5.3; docs/design/passkey-policies.md §5.1 to §5.3): a
 * factor they hold first, then what they may set up on the way, and for whom that is.
 */
final class StrongerSignInTest extends TestCase
{
    private const string NEXT = '/oauth2/authorize?client_id=spa';

    private FrozenClock $clock;
    private InMemoryUserRepository $users;
    private InMemoryMfaFactorRepository $factors;
    private InMemoryRecoveryCodeRepository $recoveryCodes;
    private InMemoryPasskeyRepository $passkeys;
    private InMemoryLoginStateStore $loginStates;
    private InMemoryMfaChallengeStore $challenges;
    private Sessions $sessions;
    private User $user;

    #[\Override]
    protected function setUp(): void
    {
        $this->clock = new FrozenClock();
        $this->users = new InMemoryUserRepository();
        $this->factors = new InMemoryMfaFactorRepository(new InMemoryTransactionManager());
        $this->recoveryCodes = new InMemoryRecoveryCodeRepository();
        $this->passkeys = new InMemoryPasskeyRepository();
        $this->loginStates = new InMemoryLoginStateStore($this->clock);
        $this->challenges = new InMemoryMfaChallengeStore($this->clock);
        $this->sessions = new Sessions(
            new InMemorySessionStore($this->clock),
            new SecretGenerator(new SeededRandomSource(1)),
            $this->clock,
            28800,
            604800,
            new InMemoryDomainEvents(),
            FixedHosts::system(),
        );
        $this->user = User::register(
            UserId::generate(new SeededRandomSource(2)),
            'ada@example.com',
            '$hash$',
            $this->clock->now(),
        );
        $this->users->save($this->user);
    }

    // ── A second factor on the way (mfa-policies.md §5.3), unchanged ─────────────

    public function testAnAccountWithNoFactorAndAVerifiedAddressSetsASecondFactorUp(): void
    {
        $this->verify();

        $way = $this->enrol()($this->session(), self::mfa(), self::NEXT, ClientId::fromString('spa'));

        self::assertSame(StrongerSignInStep::Enrolment, $way?->step);
        $held = $this->held($way);
        self::assertSame(self::NEXT, $held->nextUrl);
        self::assertSame('spa', $held->clientId?->value);
        self::assertNull($held->passkeySetup, 'The two-factor settings, not the passkey page.');
    }

    public function testASecondFactorIsNotSetUpOnTheWayByAnUnverifiedAddressOrWhereOneIsHeld(): void
    {
        self::assertNull($this->enrol()($this->session(), self::mfa(), self::NEXT, null), 'unverified');

        $this->verify();
        $this->app();
        self::assertNull($this->enrol()($this->session(), self::mfa(), self::NEXT, null), 'an app is held');
    }

    // ── A passkey on the way (passkey-policies.md §5.2) ──────────────────────────

    public function testAnAccountWithNoFactorAndAVerifiedAddressMakesAPasskey(): void
    {
        $this->verify();

        $way = $this->enrol()($this->session(), self::phr(), self::NEXT, ClientId::fromString('spa'));

        self::assertSame(StrongerSignInStep::PasskeySetup, $way?->step);
        $held = $this->held($way);
        self::assertSame(self::NEXT, $held->nextUrl);
        self::assertSame(PasskeySetup::Required, $held->passkeySetup);
    }

    public function testTrustOnFirstUseNeedsAVerifiedAddress(): void
    {
        self::assertNull($this->enrol()($this->session(), self::phr(), self::NEXT, null));
    }

    public function testASessionThatGaveEveryFactorMakesAPasskeyWhateverItsAddress(): void
    {
        // Never easier than the account pages, which ask no verified address either.
        $this->app();

        $raised = $this->session([M::Password, M::OneTimePassword, M::MultipleFactors]);

        $way = $this->enrol()($raised, self::phr(), self::NEXT, null);

        self::assertSame(StrongerSignInStep::PasskeySetup, $way?->step);
    }

    public function testAOneFactorSessionOfAnAccountHoldingAFactorMakesNone(): void
    {
        // The factor it holds is asked first: a password alone never leads to a passkey there.
        $this->verify();
        $this->app();

        self::assertNull($this->enrol()($this->session(), self::phr(), self::NEXT, null));
    }

    public function testAnAccountHoldingAPasskeyMakesAnotherOnlyToReplaceIt(): void
    {
        $this->passkeys->save($this->passkey('held'));
        $raised = $this->session([M::Password, M::MultipleFactors]);

        self::assertNull($this->enrol()($raised, self::phr(), self::NEXT, null));
        self::assertSame(
            StrongerSignInStep::PasskeySetup,
            $this->enrol()($raised, self::phr(), self::NEXT, null, replacingAPasskey: true)?->step,
        );
        // Not from a session that gave nothing but a password.
        self::assertNull($this->enrol()($this->session(), self::phr(), self::NEXT, null, replacingAPasskey: true));
    }

    public function testAnAccountAtItsLimitMakesNoMore(): void
    {
        $this->passkeys->save($this->passkey('one'));
        $this->passkeys->save($this->passkey('two'));
        $raised = $this->session([M::Password, M::MultipleFactors]);

        self::assertNull($this->enrol(max: 2)($raised, self::phr(), self::NEXT, null, replacingAPasskey: true));
        self::assertNotNull($this->enrol(max: 3)($raised, self::phr(), self::NEXT, null, replacingAPasskey: true));
    }

    public function testWithPasskeysOffNobodyMakesOne(): void
    {
        $this->verify();

        self::assertNull($this->enrol(passkeysOn: false)($this->session(), self::phr(), self::NEXT, null));
        self::assertFalse($this->enrol(passkeysOn: false)->passkeyWithinReach($this->session()));
    }

    public function testADeactivatedAccountSetsNothingUp(): void
    {
        $this->verify();
        $this->user->deactivate($this->clock->now());
        $this->users->save($this->user);

        self::assertNull($this->enrol()($this->session(), self::phr(), self::NEXT, null));
        self::assertNull($this->enrol()($this->session(), self::mfa(), self::NEXT, null));
        self::assertFalse($this->enrol()->passkeyWithinReach($this->session()));
    }

    // ── The order (passkey-policies.md §5.1) ─────────────────────────────────────

    public function testAFactorHeldThatReachesTheRequestIsAskedBeforeAnythingIsSetUp(): void
    {
        $this->verify();
        $this->passkeys->save($this->passkey('held'));

        $way = $this->ask()($this->session(), self::phr(), self::NEXT, null);

        self::assertSame(StrongerSignInStep::StepUp, $way?->step);
        $asked = $this->challenge($way)->requirement;
        self::assertFalse($asked?->accepts(AuthenticationLevel::Mfa), 'The step asks for the passkey.');
    }

    public function testAnAuthenticatorAppIsGivenFirstOnTheWayToAPasskey(): void
    {
        // A person climbs with what they hold before they enrol more.
        $this->app();

        $way = $this->ask()($this->session(), self::phr(), self::NEXT, null);

        self::assertSame(StrongerSignInStep::StepUp, $way?->step);
        $challenge = $this->challenge($way);
        self::assertSame(self::NEXT, $challenge->nextUrl, 'Back to the same request, decided again.');
        self::assertTrue($challenge->isAnsweredBy(SecondFactors::APP), 'The step asks for MFA, which the app gives.');

        // Its session raised, the same request leads to the passkey page.
        $raised = $this->session([M::Password, M::OneTimePassword, M::MultipleFactors]);
        self::assertSame(StrongerSignInStep::PasskeySetup, $this->ask()($raised, self::phr(), self::NEXT, null)?->step);
    }

    public function testACodeThatCouldLeadNowhereIsNotAskedFor(): void
    {
        // Passkeys are off: giving the app's code would only postpone the refusal.
        $this->app();

        self::assertNull($this->ask(passkeysOn: false)($this->session(), self::phr(), self::NEXT, null));
    }

    public function testSomebodyWithNothingToGiveGoesStraightToSettingUp(): void
    {
        $this->verify();

        self::assertSame(
            StrongerSignInStep::PasskeySetup,
            $this->ask()($this->session(), self::phr(), self::NEXT, null)?->step,
        );
        self::assertSame(
            StrongerSignInStep::Enrolment,
            $this->ask()($this->session(), self::mfa(), self::NEXT, null)?->step,
        );
    }

    public function testWhatIsOutOfReachIsSaidSo(): void
    {
        // No factor, and an address nobody verified: nothing to give, nothing they may set up.
        self::assertNull($this->ask()($this->session(), self::phr(), self::NEXT, null));
        self::assertNull($this->ask()($this->session(), self::mfa(), self::NEXT, null));
    }

    // ── A lost passkey (passkey-policies.md §5.3) ────────────────────────────────

    public function testSomebodyWhoGaveEveryOtherFactorReplacesAPasskeyTheyCannotUse(): void
    {
        $this->passkeys->save($this->passkey('lost'));
        [$sessionId, $challenge] = $this->steppingUp([M::Password, M::MultipleFactors]);

        $held = $this->replace()($challenge, $sessionId);

        self::assertNotNull($held);
        $request = $this->loginStates->get($held);
        self::assertNotNull($request);
        self::assertSame(PasskeySetup::Required, $request->passkeySetup);
        self::assertSame(self::NEXT, $request->nextUrl);
        self::assertNull($this->challenges->find($challenge), 'The step-up is over.');
    }

    public function testAOneFactorSessionReplacesNothing(): void
    {
        $this->verify();
        $this->passkeys->save($this->passkey('lost'));
        [$sessionId, $challenge] = $this->steppingUp([M::Password]);

        self::assertNull($this->replace()($challenge, $sessionId));
        self::assertNotNull($this->challenges->find($challenge), 'The challenge still stands.');
    }

    public function testOnlyTheBrowserBeingSteppedUpMayAsk(): void
    {
        $this->passkeys->save($this->passkey('lost'));
        [, $challenge] = $this->steppingUp([M::Password, M::MultipleFactors]);
        $other = $this->sessions->establish(
            $this->user->id,
            [M::Password, M::MultipleFactors],
            ConnectionName::defaultPool(),
            null,
        );

        self::assertNull($this->replace()($challenge, $other), "another session's step-up");
        self::assertNull($this->replace()($challenge, null), 'no session');
        self::assertNull($this->replace()('unknown', $other), 'no challenge');
        self::assertNull($this->replace()(null, $other));
    }

    public function testASignInsChallengeIsNotAStepUp(): void
    {
        $this->passkeys->save($this->passkey('lost'));
        $sessionId = $this->sessions->establish(
            $this->user->id,
            [M::Password, M::MultipleFactors],
            ConnectionName::defaultPool(),
            null,
        );
        $this->challenges->open(
            'sign-in',
            new MfaChallenge($this->user->id, self::NEXT, null, [M::Password], ConnectionName::defaultPool()),
            300,
        );

        self::assertNull($this->replace()('sign-in', $sessionId));
    }

    // ── What the tests above are made of ─────────────────────────────────────────

    /**
     * @param positive-int $max
     */
    private function enrol(bool $passkeysOn = true, int $max = 10): BeginEnrolmentOnTheWay
    {
        return new BeginEnrolmentOnTheWay(
            $this->users,
            $this->factors,
            $passkeysOn ? $this->passkeys : null,
            $this->loginStates,
            new SecretGenerator(new SeededRandomSource(5)),
            $max,
        );
    }

    private function ask(bool $passkeysOn = true): AskForStrongerSignIn
    {
        return new AskForStrongerSignIn(
            new BeginStepUp(
                $this->challenges,
                new SecondFactors($this->factors, $this->recoveryCodes, $passkeysOn ? $this->passkeys : null),
                new SecretGenerator(new SeededRandomSource(4)),
                300,
            ),
            $this->enrol($passkeysOn),
        );
    }

    /** The request held for the way given, which must be there. */
    private function held(?StrongerSignIn $way): LoginState
    {
        self::assertNotNull($way);
        $held = $this->loginStates->get($way->handle);
        self::assertNotNull($held);

        return $held;
    }

    /** The step-up challenge opened for the way given, which must be there. */
    private function challenge(?StrongerSignIn $way): MfaChallenge
    {
        self::assertNotNull($way);
        $challenge = $this->challenges->find($way->handle);
        self::assertNotNull($challenge);

        return $challenge;
    }

    private function replace(): ReplaceLostPasskey
    {
        return new ReplaceLostPasskey($this->challenges, $this->sessions, $this->enrol());
    }

    /**
     * A session with these methods, and the step-up to `phr` opened for it.
     *
     * @param list<M> $methods
     *
     * @return array{non-empty-string, non-empty-string} The session's identifier, the challenge's handle.
     */
    private function steppingUp(array $methods): array
    {
        $sessionId = $this->sessions->establish($this->user->id, $methods, ConnectionName::defaultPool(), null);
        $session = $this->sessions->resolve($sessionId);
        self::assertNotNull($session);
        $this->challenges->open('step-up', MfaChallenge::stepUp($session, self::phr(), self::NEXT, null), 300);

        return [$sessionId, 'step-up'];
    }

    /**
     * @param list<M> $methods
     */
    private function session(array $methods = [M::Password]): Session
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

    private function verify(): void
    {
        $this->user->recordEmailVerification(true, $this->clock->now());
        $this->users->save($this->user);
    }

    /** A confirmed authenticator app on the account, with recovery codes as it brings. */
    private function app(): void
    {
        $secret = TotpSecret::generate(new SeededRandomSource(3));
        $now = $this->clock->now();
        $seeds = new TotpSeeds(new FakeSecretCipher(), 'Clavia');
        $factor = MfaFactor::stage($this->user->id, $seeds->seal($this->user->id, $secret), $now);
        self::assertTrue($factor->accept($secret, Totp::codeAt($secret, $now), $now));
        $factor->confirm($now);
        $this->factors->save($factor);
        $this->recoveryCodes->replaceAll($this->user->id, [RecoveryCode::digest('aaaa-bbbb-cccc')], $now);
    }

    private function passkey(string $seed): Passkey
    {
        return Passkey::register(
            PasskeyId::generate(new SeededRandomSource(crc32($seed))),
            $this->user->id,
            CredentialId::fromBytes(hash('sha256', $seed, true)),
            CosePublicKey::fromBytes('key'),
            CoseAlgorithm::ES256,
            0,
            [],
            null,
            false,
            false,
            PasskeyName::fromString($seed),
            $this->clock->now(),
        );
    }

    private static function mfa(): AuthenticationRequirement
    {
        return AuthenticationRequirement::none()->withMinimum(AuthenticationLevel::Mfa);
    }

    private static function phr(): AuthenticationRequirement
    {
        return AuthenticationRequirement::none()->withMinimum(AuthenticationLevel::PhishingResistant);
    }
}
