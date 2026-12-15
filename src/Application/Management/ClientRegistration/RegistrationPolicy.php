<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\ClientRegistration;

/**
 * How this deployment lets clients register themselves (RFC 7591), and how long it keeps the ones never used:
 * `GET /api/v1/client-registration`.
 */
final readonly class RegistrationPolicy
{
    /**
     * @param positive-int $unusedLifetimeDays     A client registered with an initial access token and never issued a
     *                                             token is deleted after this many days
     *                                             (`CLAVIA_CLIENT_REGISTRATION_UNUSED_LIFETIME`).
     * @param positive-int $openUnusedLifetimeDays A client registered with none (unvetted) and never issued a token is
     *                                             deleted after this many days
     *                                             (`CLAVIA_CLIENT_REGISTRATION_OPEN_UNUSED_LIFETIME`).
     * @param positive-int $openIdleLifetimeDays   An unvetted client not issued a token for this many days is deleted
     *                                             (`CLAVIA_CLIENT_REGISTRATION_OPEN_IDLE_LIFETIME`).
     */
    public function __construct(
        public RegistrationMode $mode,
        public int $unusedLifetimeDays,
        public int $openUnusedLifetimeDays,
        public int $openIdleLifetimeDays,
    ) {
    }
}
