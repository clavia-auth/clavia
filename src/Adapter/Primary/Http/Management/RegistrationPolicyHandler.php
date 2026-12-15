<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Management\ClientRegistration\ReadRegistrationPolicy;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET /api/v1/client-registration` (`getClientRegistration`): how clients may register themselves (`off`, `token`
 * or `open`), and how many days the ones never used are kept.
 */
final readonly class RegistrationPolicyHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadRegistrationPolicy $read,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        return $this->responder->json(ManagementViews::registrationPolicy(($this->read)()));
    }
}
