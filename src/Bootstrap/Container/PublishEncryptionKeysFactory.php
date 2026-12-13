<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Oidc\Keys\PublishEncryptionKeys;
use Clavia\Application\Port\EncryptionKeys;
use Psr\Container\ContainerInterface;

final class PublishEncryptionKeysFactory
{
    public function __invoke(ContainerInterface $container): PublishEncryptionKeys
    {
        /** @var EncryptionKeys $keys */
        $keys = $container->get(EncryptionKeys::class);

        return new PublishEncryptionKeys($keys);
    }
}
