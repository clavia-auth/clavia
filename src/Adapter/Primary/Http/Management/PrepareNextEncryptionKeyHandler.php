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
use Clavia\Application\Oidc\Keys\ListedEncryptionKey;
use Clavia\Application\Oidc\Keys\NextEncryptionKeyAlreadyPrepared;
use Clavia\Application\Oidc\Keys\PrepareNextEncryptionKey;
use Clavia\Application\Port\EncryptionUnavailable;
use Clavia\Application\Tenancy\KeyCustody;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `POST /api/v1/encryption-keys/next` (`prepareNextEncryptionKey`): a next encryption key for a server that has none,
 * as `clavia encryption-keys:generate --next` makes. `409` when there is one already, and where the keys are the
 * provider's.
 */
final readonly class PrepareNextEncryptionKeyHandler implements RequestHandlerInterface
{
    /**
     * @param KeyCustody $custody Whether this server keeps the tenant in scope's keys: on a remote backend,
     *                            the provider keeps the system tenant's, and every operation here answers `409`.
     */
    public function __construct(
        private PrepareNextEncryptionKey $prepare,
        private KeyCustody $custody,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        if (! $this->custody->keepsEncryptionKeys()) {
            throw new Conflict('This deployment keeps its encryption keys at the provider: name the next one there.');
        }
        try {
            $prepared = ($this->prepare)();
        } catch (NextEncryptionKeyAlreadyPrepared $already) {
            throw new Conflict($already->getMessage(), previous: $already);
        } catch (EncryptionUnavailable $unavailable) {
            return $this->responder->problem(
                new Problem(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE, $unavailable->getMessage()),
            );
        }

        return $this->responder->json(
            ManagementViews::encryptionKey(new ListedEncryptionKey($prepared, true, true)),
            StatusCodeInterface::STATUS_CREATED,
        );
    }
}
