<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Clients;

use Clavia\Domain\Claims\ClaimMappings;
use Clavia\Domain\Client\ClientJwks;

/**
 * Changes to a client's registration; null leaves a field alone. The type is not among
 * them: switching between public and confidential is a different client.
 */
final readonly class ClientChanges
{
    /**
     * @param list<string>|null $redirectUris
     * @param list<string>|null $grantTypes
     * @param list<string>|null $responseTypes
     * @param list<string>|null $postLogoutRedirectUris
     * @param bool              $changesBackChannelLogoutUri Whether `$backChannelLogoutUri` is a change —
     *                                                       null then clears it — or absent.
     * @param bool              $changesAccentColor          Whether `$accentColor` is a change — null then
     *                                                       gives the pages this server's colour back.
     * @param bool              $changesInitiateLoginUri     Whether `$initiateLoginUri` is a change — null then
     *                                                       clears it — or absent.
     * @param bool              $changesJwks                 Whether `$jwks` is a change — null then removes the
     *                                                       keys — or absent.
     * @param bool              $changesRequestObjectSigningAlg Whether `$requestObjectSigningAlg` is a change —
     *                                                       null then allows any algorithm the keys suit.
     * @param bool              $changesJwksUri              Whether `$jwksUri` is a change — null then removes it;
     *                                                       a URL removes `jwks`, as `jwks` removes the URL.
     */
    public function __construct(
        public ?string $name = null,
        public ?string $authMethod = null,
        public ?array $redirectUris = null,
        public ?array $grantTypes = null,
        public ?array $responseTypes = null,
        public ?array $postLogoutRedirectUris = null,
        public bool $changesBackChannelLogoutUri = false,
        public ?string $backChannelLogoutUri = null,
        public ?bool $backChannelLogoutSessionRequired = null,
        public ?bool $requirePkce = null,
        public ?string $mfaPolicy = null,
        public ?bool $requirePushedAuthorizationRequests = null,
        public ?bool $requireDpop = null,
        public ?ClaimMappings $claims = null,
        public bool $changesAccentColor = false,
        public ?string $accentColor = null,
        public bool $changesInitiateLoginUri = false,
        public ?string $initiateLoginUri = null,
        public bool $changesJwks = false,
        public ?ClientJwks $jwks = null,
        public bool $changesRequestObjectSigningAlg = false,
        public ?string $requestObjectSigningAlg = null,
        public ?bool $requireSignedRequestObject = null,
        public bool $changesJwksUri = false,
        public ?string $jwksUri = null,
        public bool $changesRequestObjectEncryptionAlg = false,
        public ?string $requestObjectEncryptionAlg = null,
        public bool $changesRequestObjectEncryptionEnc = false,
        public ?string $requestObjectEncryptionEnc = null,
        public ?string $organizationUsage = null,
    ) {
    }
}
