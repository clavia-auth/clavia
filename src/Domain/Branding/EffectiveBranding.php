<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Branding;

/**
 * What a page wears (docs/design/multi-tenancy-organisations.md §2, *Branding*): each value falls back on its own,
 * level by level, to Clavia's look. The name and the logo are the last level's that has one; every level's
 * stylesheet is linked, in order, so the cascade lets the later level's colours win one by one, and a tenant's page
 * background stays under an application's accent colour.
 */
final readonly class EffectiveBranding
{
    /**
     * @param list<Look>            $stylesheets The levels with a stylesheet, the one that wins last.
     * @param non-empty-string|null $customCss   The version of the tenant's own stylesheet, linked after them all,
     *                                           in its own cascade layer.
     */
    private function __construct(
        public ?string $name,
        public ?Look $logo,
        public array $stylesheets,
        public ?string $applicationName,
        public ?string $customCss = null,
    ) {
    }

    /** The looks of the levels the page serves, Clavia's own winning over none of them: in {@see BrandingLevel}'s order. */
    public static function of(Look ...$levels): self
    {
        usort($levels, static fn (Look $a, Look $b): int => self::rank($a->level) <=> self::rank($b->level));
        $name = null;
        $logo = null;
        $application = null;
        $stylesheets = [];
        $customCss = null;
        foreach ($levels as $look) {
            $customCss = $look->customCssVersion ?? $customCss;
            $name = $look->name ?? $name;
            $logo = $look->logoVersion === null ? $logo : $look;
            if ($look->styleVersion !== null) {
                $stylesheets[] = $look;
            }
            if ($look->level === BrandingLevel::Application) {
                $application = $look->name;
            }
        }

        return new self($name, $logo, $stylesheets, $application, $customCss);
    }

    /** Whether the page wears Clavia's own look alone: no level sets anything. */
    public function isClavias(): bool
    {
        return $this->name === null && $this->logo === null && $this->stylesheets === [] && $this->customCss === null;
    }

    private static function rank(BrandingLevel $level): int
    {
        return (int) array_search($level, BrandingLevel::cases(), true);
    }
}
