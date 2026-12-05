<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Management;

use Clavia\Application\Management\MfaPolicies;
use Clavia\Application\Management\PolicyCannotBeMet;
use Clavia\Domain\Authentication\MfaPolicy;
use Clavia\Domain\Shared\InvalidValue;
use PHPUnit\Framework\TestCase;

/**
 * A policy is kept only if somebody could meet it on this server
 * (docs/design/passkey-policies.md §2).
 */
final class MfaPoliciesTest extends TestCase
{
    public function testWithPasskeysOnEveryPolicyCanBeSet(): void
    {
        $policies = new MfaPolicies(true);

        self::assertSame(MfaPolicy::Optional, $policies->named('optional'));
        self::assertSame(MfaPolicy::Required, $policies->named('required'));
        self::assertSame(MfaPolicy::PhishingResistant, $policies->named('phishing_resistant'));
    }

    public function testWithPasskeysOffOnlyThePolicyThatNeedsOneIsRefused(): void
    {
        $policies = new MfaPolicies(false);

        self::assertSame(MfaPolicy::Optional, $policies->named('optional'));
        self::assertSame(MfaPolicy::Required, $policies->named('required'));
        $this->expectException(PolicyCannotBeMet::class);
        $policies->named('phishing_resistant');
    }

    public function testAValueNamingNoPolicyIsInvalidWhateverTheServerOffers(): void
    {
        $this->expectException(InvalidValue::class);
        new MfaPolicies(false)->named('passkey');
    }
}
