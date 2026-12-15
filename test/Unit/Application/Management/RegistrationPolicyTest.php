<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Management;

use Clavia\Application\Management\ClientRegistration\ReadRegistrationPolicy;
use Clavia\Application\Management\ClientRegistration\RegistrationMode;
use Clavia\Application\Management\ClientRegistration\RegistrationPolicy;
use Clavia\Configuration\ClientRegistration;
use PHPUnit\Framework\TestCase;

/**
 * `GET /api/v1/client-registration` (#431): the deployment's registration settings, handed over, never read here.
 */
final class RegistrationPolicyTest extends TestCase
{
    public function testTheModesAreTheSettingsValuesOneForOne(): void
    {
        // The composition root maps one to the other by value: a case added to the setting must be added here.
        self::assertSame(
            array_map(static fn (ClientRegistration $mode): string => $mode->value, ClientRegistration::cases()),
            array_map(static fn (RegistrationMode $mode): string => $mode->value, RegistrationMode::cases()),
        );
    }

    public function testThePolicyReadIsThePolicyGiven(): void
    {
        $policy = new RegistrationPolicy(RegistrationMode::Token, 30, 1, 45);

        self::assertSame($policy, new ReadRegistrationPolicy($policy)());
    }
}
