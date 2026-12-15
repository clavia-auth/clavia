<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

/**
 * The counters kept per client address, which are the instance's, never a tenant's (docs/design/
 * multi-tenancy.md §2, *Redis*): an address that guesses, registers or asks for mail spends one budget,
 * however many tenants it calls. Each case is one counter, named as its keys always were.
 */
enum AddressCounter: string
{
    /** Failed sign-ins from the address (`LoginThrottle`). */
    case SignIn = 'address';
    /** Failed client or provisioning-token authentications (`ClientFailureThrottle`). */
    case ClientAuthentication = 'oauth-address';
    /** Wrong user codes at device approval (`UserCodeThrottle`). */
    case DeviceUserCode = 'device-address';
    /** Refused encrypted request objects (`RequestObjectThrottle`). */
    case RequestObject = 'request-object';
    /** Sign-ups (`SignUp`). */
    case SignUp = 'sign-up-address';
    /** Protected dynamic registrations (`RegisterClientDynamically`). */
    case ClientRegistration = 'client-registration-address';
    /** Open dynamic registrations (`RegisterClientDynamically`). */
    case OpenClientRegistration = 'client-registration-open';
    /** Passwordless mail sent (`EmailSendLimit`, `passwordless`). */
    case PasswordlessMail = 'passwordless-address';
    /** Account mail sent (`EmailSendLimit`, `account`). */
    case AccountMail = 'account-address';
}
