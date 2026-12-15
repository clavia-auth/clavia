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
 * `GET /api/v1/client-registration`: how clients may register themselves here, and how long the ones never used
 * are kept, so an operator need not guess the deployment's settings from discovery.
 *
 * The policy is configuration: the composition root reads it from the settings and hands it over, so this
 * reads no setting itself, and nothing here can change it.
 */
final readonly class ReadRegistrationPolicy
{
    public function __construct(private RegistrationPolicy $policy)
    {
    }

    public function __invoke(): RegistrationPolicy
    {
        return $this->policy;
    }
}
