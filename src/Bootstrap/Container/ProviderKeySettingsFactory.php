<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Application\Tenancy\ProviderKeySettings;
use Clavia\Bootstrap\SigningBackend;
use Clavia\Configuration\Settings;
use Clavia\Domain\Tenancy\KeyUsage;
use Psr\Container\ContainerInterface;

final class ProviderKeySettingsFactory
{
    public function __invoke(ContainerInterface $container): ProviderKeySettings
    {
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);

        return new ProviderKeySettings(
            ! SigningBackend::managesItsKeys($settings),
            $settings->samlKeyBackend->isRemote(),
            [
                KeyUsage::Signing->value => self::named([
                    $settings->signingKeyRef,
                    $settings->signingNextKeyRef,
                    ...$settings->signingRetiredKeyRefs,
                ]),
                KeyUsage::Encryption->value => self::named([
                    $settings->encryptionKeyRef,
                    $settings->encryptionNextKeyRef,
                    ...$settings->encryptionRetiredKeyRefs,
                ]),
                KeyUsage::SamlSigning->value => self::named([
                    $settings->samlSigningKeyRef,
                    $settings->samlNextSigningKeyRef,
                ]),
                KeyUsage::SamlEncryption->value => self::named([
                    $settings->samlEncryptionKeyRef,
                    $settings->samlNextEncryptionKeyRef,
                    ...$settings->samlRetiredEncryptionKeyRefs,
                ]),
            ],
        );
    }

    /**
     * @param list<string|null> $references
     *
     * @return list<string>
     */
    private static function named(array $references): array
    {
        return array_values(array_filter($references, static fn (?string $reference): bool => $reference !== null));
    }
}
