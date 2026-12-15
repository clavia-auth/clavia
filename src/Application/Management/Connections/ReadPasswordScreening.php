<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Connections;

/**
 * `GET /api/v1/password-screening`: whether a password chosen in a pool is screened against breached passwords, so an
 * operator sees the check off without reading the deployment's settings.
 *
 * Configuration: the composition root reads it from the settings and hands it over, so this reads no setting
 * itself, and nothing here can change it.
 */
final readonly class ReadPasswordScreening
{
    public function __construct(private PasswordScreening $screening)
    {
    }

    public function __invoke(): PasswordScreening
    {
        return $this->screening;
    }
}
