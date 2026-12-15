<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Management\Conflict;
use Clavia\Application\Management\NotFound;
use Clavia\Application\Oidc\Keys\PreviewSigningKeyRevocation;
use Clavia\Application\Oidc\Keys\SigningKeyNotFound;
use Clavia\Application\Tenancy\KeyCustody;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET /api/v1/signing-keys/{kid}/revocation` (`previewSigningKeyRevocation`): how many live access tokens revoking
 * the key would revoke, the exact part and the estimate apart, nothing changed. `404` for an unknown `kid`; `409`
 * where the keys are the provider's, as for every other key operation.
 */
final readonly class SigningKeyRevocationHandler implements RequestHandlerInterface
{
    /**
     * @param KeyCustody $custody Whether this server keeps the tenant in scope's keys: on a remote backend,
     *                            the provider keeps the system tenant's, and every operation here answers `409`.
     */
    public function __construct(
        private PreviewSigningKeyRevocation $preview,
        private KeyCustody $custody,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        if (! $this->custody->keepsSigningKeys()) {
            throw new Conflict('This deployment keeps its signing keys at the provider: they are not revoked here.');
        }

        try {
            $preview = ($this->preview)(ManagementRequest::of($request)->path('kid'));
        } catch (SigningKeyNotFound) {
            throw NotFound::of('signing key');
        }

        return $this->responder->json(ManagementViews::revocationPreview($preview));
    }
}
