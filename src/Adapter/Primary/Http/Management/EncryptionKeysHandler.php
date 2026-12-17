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
use Clavia\Application\Oidc\Keys\ListEncryptionKeys;
use Clavia\Application\Oidc\Keys\RotateEncryptionKey;
use Clavia\Application\Port\EncryptionUnavailable;
use Clavia\Application\Tenancy\KeyCustody;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET /api/v1/encryption-keys` (`listEncryptionKeys`) and `POST /api/v1/encryption-keys/rotate`
 * (`rotateEncryptionKey`): what `clavia encryption-keys:list` and `encryption-keys:rotate` do, for the `postgres`
 * backend (docs/design/encrypted-request-objects.md §4). A key is described by its `kid`, its place in the rotation,
 * and whether it is published and still decrypts, never by private material.
 *
 * Any other backend keeps its keys at the provider (#396): both operations answer `409` there.
 */
final readonly class EncryptionKeysHandler implements RequestHandlerInterface
{
    /**
     * @param KeyCustody $custody Whether this server keeps the tenant in scope's keys: on a remote backend,
     *                            the provider keeps the system tenant's, and every operation here answers `409`.
     */
    public function __construct(
        private ListEncryptionKeys $list,
        private RotateEncryptionKey $rotate,
        private KeyCustody $custody,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        if (! $this->custody->keepsEncryptionKeys()) {
            throw new Conflict('This deployment keeps its encryption keys at the provider: rotate them there.');
        }
        if ($request->getMethod() === RequestMethodInterface::METHOD_GET) {
            return $this->responder->jsonList(array_map(ManagementViews::encryptionKey(...), ($this->list)()));
        }
        if ($request->getMethod() !== RequestMethodInterface::METHOD_POST) {
            throw new LogicException('Routed with a method the handler does not serve.');
        }
        try {
            $rotation = ($this->rotate)();
        } catch (EncryptionUnavailable $unavailable) {
            return $this->responder->problem(
                new Problem(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE, $unavailable->getMessage()),
            );
        }

        return $this->responder->json(ManagementViews::encryptionRotation($rotation));
    }
}
