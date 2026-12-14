<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Primary\Http\Auth;

use Clavia\Adapter\Primary\Http\Auth\MfaPages;
use Clavia\Application\Authentication\Mfa\SecondFactorPage;
use PHPUnit\Framework\TestCase;

/**
 * What the second-factor page offers (#299): the factor the person carries, with a recovery code behind
 * a link — and in front of them only where nothing else is left to answer with.
 */
final class MfaChallengePageTest extends TestCase
{
    public function testTheUsualScreenAsksForTheAppAndOffersTheWayOut(): void
    {
        $page = MfaPages::challenge($this->offering(authenticatorApp: true))->variables;

        self::assertFalse($page['recoveryScreen']);
        self::assertTrue($page['codeField'], 'The app answers with a code.');
        self::assertTrue($page['lostDevice'], 'A recovery code is reached from here.');
        self::assertNull($page['goBack']);
    }

    public function testTheRecoveryScreenIsTheOneAskedFor(): void
    {
        $page = MfaPages::challenge($this->offering(authenticatorApp: true), recovery: true)->variables;

        self::assertTrue($page['recoveryScreen']);
        self::assertFalse($page['lostDevice'], 'It is already here.');
        self::assertSame('app', $page['goBack'], 'The app is still there to go back to.');
    }

    /**
     * #411: the way back names what the account holds, read from the page: the recovery screen opens no
     * passkey ceremony, so an account holding only a passkey still has one to go back to.
     */
    public function testTheWayBackNamesWhatTheAccountHolds(): void
    {
        $passkey = new SecondFactorPage([], false, true);
        $both = new SecondFactorPage([], true, true);

        self::assertSame('passkey', MfaPages::challenge($passkey, recovery: true)->variables['goBack']);
        self::assertSame('both', MfaPages::challenge($both, recovery: true)->variables['goBack']);
    }

    /** A recovery code is not offered where it cannot answer: a step-up asking for a passkey, say. */
    public function testWithoutRecoveryCodesNothingLeadsToThem(): void
    {
        $page = MfaPages::challenge($this->offering(authenticatorApp: true, recoveryCode: false))->variables;

        self::assertFalse($page['recoveryScreen']);
        self::assertFalse($page['lostDevice']);

        $asked = MfaPages::challenge(
            $this->offering(authenticatorApp: true, recoveryCode: false),
            recovery: true,
        )->variables;

        self::assertFalse($asked['recoveryScreen'], 'Asking for a screen that answers nothing gives the usual one.');
    }

    /** Where a recovery code is all that is left, it is the screen itself rather than a link. */
    public function testWithNothingElseLeftTheRecoveryScreenIsTheChallenge(): void
    {
        $page = MfaPages::challenge($this->offering())->variables;

        self::assertTrue($page['recoveryScreen']);
        self::assertTrue($page['codeField']);
        self::assertFalse($page['lostDevice']);
        self::assertNull($page['goBack'], 'There is nowhere to go back to.');
    }

    /** docs/design/passkey-policies.md §5.3: the way to another passkey is the page's to say, as told. */
    public function testTheWayToAnotherPasskeyIsShownOnlyWhereThePageIsToldTo(): void
    {
        $onlyAPasskey = new SecondFactorPage([], false, true, false, true, 'Vault', replacePasskey: true);

        self::assertTrue(MfaPages::challenge($onlyAPasskey)->variables['replacePasskey']);
        self::assertFalse(MfaPages::challenge($this->offering(authenticatorApp: true))->variables['replacePasskey']);
    }

    private function offering(bool $authenticatorApp = false, bool $recoveryCode = true): SecondFactorPage
    {
        return new SecondFactorPage([], $authenticatorApp, false, $recoveryCode);
    }
}
