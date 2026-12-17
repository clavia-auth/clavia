<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Persistence\PhpDb;

use Clavia\Domain\Branding\BrandName;
use Clavia\Domain\Branding\CustomCss;
use Clavia\Domain\Branding\Logo;
use Clavia\Domain\Branding\PageBackground;
use Clavia\Domain\Branding\Branding;
use Clavia\Domain\Branding\TenantBrandingRepository;
use Clavia\Domain\Client\AccentColor;
use Clavia\Domain\Client\ColorScheme;
use LogicException;

/**
 * The tenant's look in `tenant_branding`, one row per tenant, made the first time anything is saved. The logo is
 * `bytea`, carried in and out as base64 so no binary string crosses the driver, and read only when its file is
 * asked for: a page reads its version alone.
 *
 * @psalm-type Row = array{display_name: string|null, accent_color: string|null, background_light: string|null,
 *     background_dark: string|null, logo_version: non-empty-string|null,
 *     custom_css_version: non-empty-string|null}
 */
final readonly class PhpDbTenantBrandingRepository implements TenantBrandingRepository
{
    private const string COLUMNS = 'display_name, accent_color, background_light, background_dark, logo_version,'
        . ' custom_css_version';

    public function __construct(private Database $database)
    {
    }

    #[\Override]
    public function find(): Branding
    {
        /** @var Row|null $row */
        $row = $this->database->fetchOne(
            'SELECT ' . self::COLUMNS . ' FROM tenant_branding WHERE tenant_id = :tenant',
        );

        return $row === null ? Branding::none() : self::hydrate($row);
    }

    #[\Override]
    public function lockForChange(): Branding
    {
        if (! $this->database->inTransaction()) {
            throw new LogicException("A tenant's branding can only be locked inside a transaction.");
        }
        // A row to hold: none is there before the first change, and a lock on nothing holds nothing.
        $this->database->execute('INSERT INTO tenant_branding DEFAULT VALUES ON CONFLICT (tenant_id) DO NOTHING');
        /** @var Row $row */
        $row = $this->database->fetchOne(
            'SELECT ' . self::COLUMNS . ' FROM tenant_branding WHERE tenant_id = :tenant FOR UPDATE',
        );

        return self::hydrate($row);
    }

    #[\Override]
    public function save(Branding $branding): void
    {
        $this->database->execute(
            <<<'SQL'
                INSERT INTO tenant_branding (display_name, accent_color, background_light, background_dark)
                VALUES (:display_name, :accent_color, :background_light, :background_dark)
                ON CONFLICT (tenant_id) DO UPDATE SET
                    display_name = EXCLUDED.display_name,
                    accent_color = EXCLUDED.accent_color,
                    background_light = EXCLUDED.background_light,
                    background_dark = EXCLUDED.background_dark
                SQL,
            [
                'display_name' => $branding->name?->value,
                'accent_color' => $branding->accentColor?->hex,
                'background_light' => $branding->lightBackground?->hex,
                'background_dark' => $branding->darkBackground?->hex,
            ],
        );
    }

    #[\Override]
    public function logo(): ?Logo
    {
        /** @var string|null $content */
        $content = $this->database->fetchValue(
            "SELECT encode(logo_content, 'base64') FROM tenant_branding WHERE tenant_id = :tenant",
        );

        return $content === null ? null : Logo::restore(base64_decode($content));
    }

    #[\Override]
    public function saveLogo(Logo $logo): void
    {
        $this->database->execute(
            <<<'SQL'
                INSERT INTO tenant_branding (logo_media_type, logo_content, logo_version)
                VALUES (:media_type, decode(:content, 'base64'), :version)
                ON CONFLICT (tenant_id) DO UPDATE SET
                    logo_media_type = EXCLUDED.logo_media_type,
                    logo_content = EXCLUDED.logo_content,
                    logo_version = EXCLUDED.logo_version
                SQL,
            ['media_type' => $logo->mediaType, 'content' => base64_encode($logo->content), 'version' => $logo->version],
        );
    }

    #[\Override]
    public function deleteLogo(): bool
    {
        return $this->database->execute(
            <<<'SQL'
                UPDATE tenant_branding SET logo_media_type = NULL, logo_content = NULL, logo_version = NULL
                WHERE tenant_id = :tenant AND logo_version IS NOT NULL
                SQL,
        ) > 0;
    }

    #[\Override]
    public function css(): ?CustomCss
    {
        /** @var string|null $css */
        $css = $this->database->fetchValue('SELECT custom_css FROM tenant_branding WHERE tenant_id = :tenant');

        return $css === null ? null : CustomCss::restore($css);
    }

    #[\Override]
    public function saveCss(?CustomCss $css): void
    {
        $this->database->execute(
            <<<'SQL'
                INSERT INTO tenant_branding (custom_css, custom_css_version) VALUES (:css, :version)
                ON CONFLICT (tenant_id) DO UPDATE SET
                    custom_css = EXCLUDED.custom_css,
                    custom_css_version = EXCLUDED.custom_css_version
                SQL,
            ['css' => $css?->text, 'version' => $css?->version],
        );
    }

    /** @param Row $row */
    private static function hydrate(array $row): Branding
    {
        return Branding::restore(
            $row['display_name'] === null ? null : BrandName::fromString($row['display_name']),
            $row['accent_color'] === null ? null : AccentColor::fromString($row['accent_color']),
            $row['background_light'] === null
                ? null
                : PageBackground::fromString($row['background_light'], ColorScheme::Light),
            $row['background_dark'] === null
                ? null
                : PageBackground::fromString($row['background_dark'], ColorScheme::Dark),
            $row['logo_version'],
            $row['custom_css_version'],
        );
    }
}
