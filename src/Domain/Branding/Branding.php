<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Branding;

use Clavia\Domain\Client\AccentColor;
use Clavia\Domain\Client\ColorScheme;

/**
 * A look on the sign-in pages, a tenant's or an organisation's (docs/design/multi-tenancy-organisations.md §2,
 * *Branding*): a display name, an accent colour, a page background per colour scheme and a logo, each optional, each
 * falling back on its own ({@see EffectiveBranding}). An organisation's name is its display name, never one of
 * these: the name here is the tenant's.
 *
 * The logo is kept apart (`saveLogo()` of its repository): this carries only its version, read with the rest,
 * which is what a page names it by.
 */
final readonly class Branding
{
    /**
     * @param non-empty-string|null $logoVersion
     * @param non-empty-string|null $cssVersion  The tenant's own stylesheet's ({@see CustomCss}), kept apart too; an
     *                                           organisation never has one.
     */
    private function __construct(
        public ?BrandName $name,
        public ?AccentColor $accentColor,
        public ?PageBackground $lightBackground,
        public ?PageBackground $darkBackground,
        public ?string $logoVersion,
        public ?string $cssVersion = null,
    ) {
    }

    /** Clavia's own look: nothing set. */
    public static function none(): self
    {
        return new self(null, null, null, null, null);
    }

    /**
     * As kept, read back.
     *
     * @param non-empty-string|null $logoVersion
     * @param non-empty-string|null $cssVersion
     */
    public static function restore(
        ?BrandName $name,
        ?AccentColor $accentColor,
        ?PageBackground $lightBackground,
        ?PageBackground $darkBackground,
        ?string $logoVersion,
        ?string $cssVersion = null,
    ): self {
        return new self($name, $accentColor, $lightBackground, $darkBackground, $logoVersion, $cssVersion);
    }

    public function withName(?BrandName $name): self
    {
        return clone($this, ['name' => $name]);
    }

    public function withAccentColor(?AccentColor $accentColor): self
    {
        return clone($this, ['accentColor' => $accentColor]);
    }

    /** The background of one colour scheme, or none for Clavia's own there. */
    public function withBackground(ColorScheme $scheme, ?PageBackground $background): self
    {
        if ($background !== null && $background->scheme !== $scheme) {
            throw new \LogicException('A page background is for the scheme it was checked against.');
        }

        return $scheme === ColorScheme::Light
            ? clone($this, ['lightBackground' => $background])
            : clone($this, ['darkBackground' => $background]);
    }

    public function background(ColorScheme $scheme): ?PageBackground
    {
        return $scheme === ColorScheme::Light ? $this->lightBackground : $this->darkBackground;
    }

    /**
     * What the pages name the tenant's stylesheet by: the first sixteen hexadecimal digits of a SHA-256 of the
     * colours it holds, so a change is a new address; null when it holds none, and the pages link none.
     *
     * @return non-empty-string|null
     */
    public function styleVersion(): ?string
    {
        if ($this->accentColor === null && $this->lightBackground === null && $this->darkBackground === null) {
            return null;
        }

        return substr(hash('sha256', implode('|', [
            $this->accentColor->hex ?? '',
            $this->lightBackground->hex ?? '',
            $this->darkBackground->hex ?? '',
        ])), 0, 16);
    }

    /**
     * The values this differs from `$other` in, by their names in the Management API, the logo left out.
     *
     * @return list<non-empty-string>
     */
    public function differences(self $other): array
    {
        $fields = [];
        if ($this->name?->value !== $other->name?->value) {
            $fields[] = 'display_name';
        }
        if ($this->accentColor?->hex !== $other->accentColor?->hex) {
            $fields[] = 'accent_color';
        }
        if (
            $this->lightBackground?->hex !== $other->lightBackground?->hex
            || $this->darkBackground?->hex !== $other->darkBackground?->hex
        ) {
            $fields[] = 'page_background';
        }

        return $fields;
    }
}
