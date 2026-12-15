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
use Clavia\Application\Management\ManagementPermission;
use Clavia\Application\Oidc\Keys\ListSigningKeys;
use Clavia\Application\Oidc\Keys\NoSigningKeyToRevoke;
use Clavia\Application\Oidc\Keys\RotateAndRevokeSigningKey;
use Clavia\Application\Oidc\Keys\RotateSigningKey;
use Clavia\Application\Port\EncryptionUnavailable;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET /api/v1/signing-keys` (`listSigningKeys`) and `POST /api/v1/signing-keys/rotate`
 * (`rotateSigningKey`): what `clavia keys:list` and `keys:rotate` do, for the `postgres`
 * backend, whose keys this server keeps. A rotation sent `{"revoke": true}` is *rotate and revoke*
 * (`keys:rotate --revoke`), which needs `delete:signing_keys` as well.
 *
 * A key is described by its `kid`, algorithm, place in the rotation and self-signed certificate,
 * never by private material: the private key never leaves the signing backend, and the certificate
 * holds only the public key, which the JWKS publishes anyway.
 * Any other backend keeps its keys at the provider, where they are rotated; both operations
 * answer `409` there, and the use cases are not even built (they would need a key store this
 * server does not have).
 */
final readonly class SigningKeysHandler implements RequestHandlerInterface
{
    /**
     * @param ListSigningKeys|null           $list            Null when the keys are the provider's.
     * @param RotateSigningKey|null          $rotate          Null when the keys are the provider's.
     * @param RotateAndRevokeSigningKey|null $rotateAndRevoke Null when the keys are the provider's.
     */
    public function __construct(
        private ?ListSigningKeys $list,
        private ?RotateSigningKey $rotate,
        private ?RotateAndRevokeSigningKey $rotateAndRevoke,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        if ($this->list === null || $this->rotate === null || $this->rotateAndRevoke === null) {
            throw new Conflict('This deployment keeps its signing keys at the provider: rotate them there.');
        }

        if ($request->getMethod() === RequestMethodInterface::METHOD_GET) {
            return $this->responder->jsonList(array_map(ManagementViews::listedSigningKey(...), ($this->list)()));
        }
        if ($request->getMethod() !== RequestMethodInterface::METHOD_POST) {
            throw new LogicException('Routed with a method the handler does not serve.');
        }

        $management = ManagementRequest::of($request);
        $revoke = $management->body->bool('revoke') === true;
        if ($revoke) {
            // Revoking breaks every token the key signed: a scope of its own, on top of the operation's
            // `create:signing_keys`, checked before anything changes (docs/design/signing-key-rotation.md §2).
            $management->caller->require(ManagementPermission::DeleteSigningKeys);
        }

        try {
            $rotation = $revoke ? ($this->rotateAndRevoke)() : ($this->rotate)();
        } catch (NoSigningKeyToRevoke $nothing) {
            throw new Conflict($nothing->getMessage(), previous: $nothing);
        } catch (EncryptionUnavailable $unavailable) {
            return $this->responder->problem(
                new Problem(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE, $unavailable->getMessage()),
            );
        }

        return $this->responder->json(ManagementViews::rotation($rotation));
    }
}
