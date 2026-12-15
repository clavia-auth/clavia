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
use Clavia\Application\Oidc\Keys\RevokeSigningKey;
use Clavia\Application\Oidc\Keys\SigningKeyNotFound;
use Clavia\Application\Oidc\Keys\SigningKeyStillInUse;
use Clavia\Application\Tenancy\KeyCustody;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `POST /api/v1/signing-keys/{kid}/revoke` (`revokeSigningKey`): withdraw a retired key at once, as
 * `clavia keys:revoke` does (docs/design/signing-key-rotation.md §5.3). `404` for an unknown `kid`; `409`
 * for the active or the next key, which *rotate and revoke* replaces, and where the keys are the
 * provider's; a revoked key answers as it is.
 */
final readonly class RevokeSigningKeyHandler implements RequestHandlerInterface
{
    /**
     * @param KeyCustody $custody Whether this server keeps the tenant in scope's keys: on a remote backend,
     *                            the provider keeps the system tenant's, and every operation here answers `409`.
     */
    public function __construct(
        private RevokeSigningKey $revoke,
        private KeyCustody $custody,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        if (! $this->custody->keepsSigningKeys()) {
            throw new Conflict(
                'This deployment keeps its signing keys at the provider: remove the key from '
                . 'CLAVIA_SIGNING_RETIRED_KEY_REFS and disable it there.',
            );
        }
        $kid = ManagementRequest::of($request)->path('kid');
        if ($kid === '') {
            throw NotFound::of('signing key');
        }

        try {
            $revoked = ($this->revoke)($kid);
        } catch (SigningKeyNotFound) {
            throw NotFound::of('signing key');
        } catch (SigningKeyStillInUse $inUse) {
            throw new Conflict($inUse->getMessage(), previous: $inUse);
        }

        return $this->responder->json(ManagementViews::signingKey($revoked));
    }
}
