<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Persistence\PhpDb;

use Clavia\Domain\Branding\Branding;
use Clavia\Domain\Branding\Logo;
use Clavia\Domain\Branding\OrganizationBrandingRepository;
use Clavia\Domain\Branding\PageBackground;
use Clavia\Domain\Client\AccentColor;
use Clavia\Domain\Client\ColorScheme;
use Clavia\Domain\Organization\OrganizationId;
use LogicException;

/**
 * Organisations' looks in `organization_branding`, one row per organisation, made the first time it is held for a
 * change, and gone with the organisation (a cascade). The logo is carried in and out as base64, and read only when
 * its file is asked for.
 *
 * @psalm-type Row = array{accent_color: string|null, background_light: string|null, background_dark: string|null,
 *     logo_version: non-empty-string|null}
 */
final readonly class PhpDbOrganizationBrandingRepository implements OrganizationBrandingRepository
{
    private const string COLUMNS = 'accent_color, background_light, background_dark, logo_version';

    public function __construct(private Database $database)
    {
    }

    #[\Override]
    public function find(OrganizationId $organization): Branding
    {
        /** @var Row|null $row */
        $row = $this->database->fetchOne(
            'SELECT ' . self::COLUMNS . ' FROM organization_branding'
            . ' WHERE tenant_id = :tenant AND organization_id = :organization',
            ['organization' => $organization->value],
        );

        return $row === null ? Branding::none() : self::hydrate($row);
    }

    #[\Override]
    public function lockForChange(OrganizationId $organization): ?Branding
    {
        if (! $this->database->inTransaction()) {
            throw new LogicException("An organization's branding can only be locked inside a transaction.");
        }
        // A row to hold, for an organisation that exists: the organisation is held too (`FOR KEY SHARE`), so a
        // deletion waits for this change, or this one finds no organisation.
        $this->database->execute(
            <<<'SQL'
                INSERT INTO organization_branding (organization_id)
                SELECT id FROM organizations WHERE tenant_id = :tenant AND id = :organization FOR KEY SHARE
                ON CONFLICT (tenant_id, organization_id) DO NOTHING
                SQL,
            ['organization' => $organization->value],
        );
        /** @var Row|null $row */
        $row = $this->database->fetchOne(
            'SELECT ' . self::COLUMNS . ' FROM organization_branding'
            . ' WHERE tenant_id = :tenant AND organization_id = :organization FOR UPDATE',
            ['organization' => $organization->value],
        );

        return $row === null ? null : self::hydrate($row);
    }

    #[\Override]
    public function save(OrganizationId $organization, Branding $branding): void
    {
        $this->database->execute(
            <<<'SQL'
                UPDATE organization_branding SET
                    accent_color = :accent_color,
                    background_light = :background_light,
                    background_dark = :background_dark
                WHERE tenant_id = :tenant AND organization_id = :organization
                SQL,
            [
                'organization' => $organization->value,
                'accent_color' => $branding->accentColor?->hex,
                'background_light' => $branding->lightBackground?->hex,
                'background_dark' => $branding->darkBackground?->hex,
            ],
        );
    }

    #[\Override]
    public function logo(OrganizationId $organization): ?Logo
    {
        /** @var string|null $content */
        $content = $this->database->fetchValue(
            "SELECT encode(logo_content, 'base64') FROM organization_branding"
            . ' WHERE tenant_id = :tenant AND organization_id = :organization',
            ['organization' => $organization->value],
        );

        return $content === null ? null : Logo::restore(base64_decode($content));
    }

    #[\Override]
    public function saveLogo(OrganizationId $organization, Logo $logo): void
    {
        $this->database->execute(
            <<<'SQL'
                UPDATE organization_branding SET
                    logo_media_type = :media_type,
                    logo_content = decode(:content, 'base64'),
                    logo_version = :version
                WHERE tenant_id = :tenant AND organization_id = :organization
                SQL,
            [
                'organization' => $organization->value,
                'media_type' => $logo->mediaType,
                'content' => base64_encode($logo->content),
                'version' => $logo->version,
            ],
        );
    }

    #[\Override]
    public function deleteLogo(OrganizationId $organization): bool
    {
        return $this->database->execute(
            <<<'SQL'
                UPDATE organization_branding SET logo_media_type = NULL, logo_content = NULL, logo_version = NULL
                WHERE tenant_id = :tenant AND organization_id = :organization AND logo_version IS NOT NULL
                SQL,
            ['organization' => $organization->value],
        ) > 0;
    }

    /** @param Row $row */
    private static function hydrate(array $row): Branding
    {
        return Branding::restore(
            null,
            $row['accent_color'] === null ? null : AccentColor::fromString($row['accent_color']),
            $row['background_light'] === null
                ? null
                : PageBackground::fromString($row['background_light'], ColorScheme::Light),
            $row['background_dark'] === null
                ? null
                : PageBackground::fromString($row['background_dark'], ColorScheme::Dark),
            $row['logo_version'],
        );
    }
}
