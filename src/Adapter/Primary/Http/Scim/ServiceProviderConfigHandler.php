<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Scim;

use Clavia\Application\Tenancy\CurrentHosts;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET /scim/v2/ServiceProviderConfig` (RFC 7643 §5, RFC 7644 §4): what this service provider
 * supports, as a directory reads it before it sends anything else.
 *
 * It states what exists: PATCH, ETags (`If-Match`), and filtering in the subset of `eq` and `and`
 * directories send (docs/design/scim-provisioning.md §2). Bulk, sorting and password changes are not
 * offered (§1).
 */
final readonly class ServiceProviderConfigHandler implements RequestHandlerInterface
{
    public const string SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig';

    /** The most resources one list answer returns (`count` is capped there). */
    public const int MAX_RESULTS = 200;

    /** @param CurrentHosts $tenant Whose service provider this is: its base URL is the tenant's. */
    public function __construct(
        private ScimResponder $responder,
        private CurrentHosts $tenant,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        return $this->responder->json([
            'schemas' => [self::SCHEMA],
            'patch' => ['supported' => true],
            'bulk' => ['supported' => false, 'maxOperations' => 0, 'maxPayloadSize' => 0],
            'filter' => ['supported' => true, 'maxResults' => self::MAX_RESULTS],
            'changePassword' => ['supported' => false],
            'sort' => ['supported' => false],
            'etag' => ['supported' => true],
            'authenticationSchemes' => [[
                'type' => 'oauthbearertoken',
                'name' => 'Provisioning token',
                'description' => 'The provisioning token an operator issued for this connection, sent as '
                    . 'Authorization: Bearer.',
                'specUri' => 'https://www.rfc-editor.org/rfc/rfc6750',
                'primary' => true,
            ]],
            'meta' => [
                'resourceType' => 'ServiceProviderConfig',
                'location' => $this->tenant->hosts()->scimBaseUrl . '/ServiceProviderConfig',
            ],
        ]);
    }
}
