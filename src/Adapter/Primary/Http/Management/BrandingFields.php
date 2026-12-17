<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Management\Branding\BrandingChanges;
use Clavia\Domain\Branding\BrandName;
use Clavia\Domain\Branding\PageBackground;
use Clavia\Domain\Client\AccentColor;
use Clavia\Domain\Client\ColorScheme;
use Clavia\Domain\Shared\InvalidValue;

/**
 * A look's members as the domain takes them, the tenant's or an organisation's: each with whether it was sent, and a
 * value the domain refuses a `422` pointing at its member, naming the rule broken and never the value.
 */
final class BrandingFields
{
    private function __construct()
    {
    }

    /** @throws FieldRefused */
    public static function changes(JsonObject $body): BrandingChanges
    {
        $backgrounds = $body->object('page_background') ?? JsonObject::empty();
        $name = $body->string('display_name');
        $accent = $body->string('accent_color');
        $light = $backgrounds->string('light');
        $dark = $backgrounds->string('dark');

        return new BrandingChanges(
            $body->has('display_name'),
            self::refusedAt(
                '/display_name',
                static fn (): ?BrandName => $name === null ? null : BrandName::fromString($name),
            ),
            $body->has('accent_color'),
            self::refusedAt(
                '/accent_color',
                static fn (): ?AccentColor => $accent === null ? null : AccentColor::fromString($accent),
            ),
            $backgrounds->has('light'),
            self::refusedAt(
                '/page_background/light',
                static fn (): ?PageBackground => $light === null
                    ? null
                    : PageBackground::fromString($light, ColorScheme::Light),
            ),
            $backgrounds->has('dark'),
            self::refusedAt(
                '/page_background/dark',
                static fn (): ?PageBackground => $dark === null
                    ? null
                    : PageBackground::fromString($dark, ColorScheme::Dark),
            ),
        );
    }

    /**
     * @template T
     *
     * @param \Closure(): T $value
     *
     * @return T
     *
     * @throws FieldRefused
     */
    private static function refusedAt(string $pointer, \Closure $value): mixed
    {
        try {
            return $value();
        } catch (InvalidValue $refusal) {
            throw new FieldRefused($pointer, $refusal->getMessage());
        }
    }
}
