<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Secondary\Signing\Jose\JoseRequestObjectDecrypter;
use Clavia\Adapter\Secondary\Signing\Jose\JoseRequestObjectVerifier;
use Clavia\Application\Authentication\LoginThrottle;
use Clavia\Application\OAuth2\RequestObject\ReadRequestObject;
use Clavia\Application\Port\ClientKeySets;
use Clavia\Application\Port\EncryptionKeys;
use Clavia\Configuration\Settings;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

/**
 * The request object reader on its adapters: `web-token/jwt-library` for the signature and the content of an
 * encrypted object, this server's encryption keys for its content key, this server's issuer for the audience an
 * object must name, the key sets clients publish, and the sign-in throttle a forged encrypted object counts against.
 */
final class ReadRequestObjectFactory
{
    public function __invoke(ContainerInterface $container): ReadRequestObject
    {
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);

        /** @var ClientKeySets $keySets */
        $keySets = $container->get(ClientKeySets::class);

        /** @var EncryptionKeys $encryptionKeys */
        $encryptionKeys = $container->get(EncryptionKeys::class);
        /** @var LoginThrottle $throttle */
        $throttle = $container->get(LoginThrottle::class);

        return new ReadRequestObject(
            new JoseRequestObjectVerifier(),
            $clock,
            $settings->issuer(),
            $keySets,
            new JoseRequestObjectDecrypter($encryptionKeys),
            $throttle,
        );
    }
}
