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
 * A tenant's look on its sign-in pages (docs/design/multi-tenancy-organisations.md §2, *Branding*): a display
 * name, an accent colour, a page background per colour scheme and a logo, each optional, each falling back on its
 * own to Clavia's look, and each given way to by an application's where it sets one ({@see EffectiveBranding}).
 * A tenant's own, set by its operators: no other tenant's pages ever wear it.
 *
 * The logo is kept apart (`TenantBrandingRepository::saveLogo()`): this carries only its version, read with
 * the rest, which is what a page names it by.
 */
final readonly class TenantBranding
{
    /** @param non-empty-string|null $logoVersion */
    private function __construct(
        public ?BrandName $name,
        public ?AccentColor $accentColor,
        public ?PageBackground $lightBackground,
        public ?PageBackground $darkBackground,
        public ?string $logoVersion,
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
     */
    public static function restore(
        ?BrandName $name,
        ?AccentColor $accentColor,
        ?PageBackground $lightBackground,
        ?PageBackground $darkBackground,
        ?string $logoVersion,
    ): self {
        return new self($name, $accentColor, $lightBackground, $darkBackground, $logoVersion);
    }

    public function withName(?BrandName $name): self
    {
        return new self($name, $this->accentColor, $this->lightBackground, $this->darkBackground, $this->logoVersion);
    }

    public function withAccentColor(?AccentColor $accentColor): self
    {
        return new self($this->name, $accentColor, $this->lightBackground, $this->darkBackground, $this->logoVersion);
    }

    /** The background of one colour scheme, or none for Clavia's own there. */
    public function withBackground(ColorScheme $scheme, ?PageBackground $background): self
    {
        if ($background !== null && $background->scheme !== $scheme) {
            throw new \LogicException('A page background is for the scheme it was checked against.');
        }

        return $scheme === ColorScheme::Light
            ? new self($this->name, $this->accentColor, $background, $this->darkBackground, $this->logoVersion)
            : new self($this->name, $this->accentColor, $this->lightBackground, $background, $this->logoVersion);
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
