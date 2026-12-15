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
use Clavia\Application\OAuth2\RequestObject\ReadRequestObject;
use Clavia\Application\OAuth2\RequestObject\RequestObjectThrottle;
use Clavia\Application\Port\AttemptCounter;
use Clavia\Application\Port\ClientKeySets;
use Clavia\Application\Port\EncryptionKeys;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Configuration\Settings;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

/**
 * The request object reader on its adapters: `web-token/jwt-library` for the signature and the content of an
 * encrypted object, this server's encryption keys for its content key, this server's issuer for the audience an
 * object must name, the key sets clients publish, and the throttle a forged encrypted object counts against, as
 * strict as the sign-in's.
 */
final class ReadRequestObjectFactory
{
    public function __invoke(ContainerInterface $container): ReadRequestObject
    {
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var CurrentHosts $tenant */
        $tenant = $container->get(CurrentHosts::class);

        /** @var ClientKeySets $keySets */
        $keySets = $container->get(ClientKeySets::class);

        /** @var EncryptionKeys $encryptionKeys */
        $encryptionKeys = $container->get(EncryptionKeys::class);
        /** @var AttemptCounter $counter */
        $counter = $container->get(AttemptCounter::class);
        $maxFailures = $settings->loginMaxAttempts;
        $window = $settings->loginAttemptWindow;
        assert($maxFailures > 0 && $window > 0);

        return new ReadRequestObject(
            new JoseRequestObjectVerifier(),
            $clock,
            $tenant,
            $keySets,
            new JoseRequestObjectDecrypter($encryptionKeys),
            new RequestObjectThrottle($counter, $maxFailures, $window),
        );
    }
}
