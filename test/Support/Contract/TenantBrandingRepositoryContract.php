<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Domain\Branding\BrandName;
use Clavia\Domain\Branding\CustomCss;
use Clavia\Domain\Branding\Logo;
use Clavia\Domain\Branding\PageBackground;
use Clavia\Domain\Branding\Branding;
use Clavia\Domain\Branding\TenantBrandingRepository;
use Clavia\Domain\Client\AccentColor;
use Clavia\Domain\Client\ColorScheme;
use ClaviaTest\Support\TestImages;
use PHPUnit\Framework\Attributes\Test;

/** What every {@see TenantBrandingRepository} does, the double's and PostgreSQL's alike. */
trait TenantBrandingRepositoryContract
{
    abstract protected function tenantBranding(): TenantBrandingRepository;

    #[Test]
    public function aTenantThatSetNothingWearsClaviasLook(): void
    {
        $branding = $this->tenantBranding()->find();

        self::assertNull($branding->name);
        self::assertNull($branding->styleVersion());
        self::assertNull($branding->logoVersion);
        self::assertNull($this->tenantBranding()->logo());
        self::assertFalse($this->tenantBranding()->deleteLogo());
    }

    #[Test]
    public function theValuesAndTheLogoAreKeptApart(): void
    {
        $values = Branding::none()
            ->withName(BrandName::fromString('Acme'))
            ->withAccentColor(AccentColor::fromString('#0f766e'))
            ->withBackground(ColorScheme::Light, PageBackground::fromString('#f7f4ee', ColorScheme::Light))
            ->withBackground(ColorScheme::Dark, PageBackground::fromString('#101a14', ColorScheme::Dark));
        $logo = Logo::fromBytes(TestImages::png(64, 32));

        $this->tenantBranding()->save($values);
        $this->tenantBranding()->saveLogo($logo);
        // Saving the values again leaves the logo; removing the logo leaves the values.
        $this->tenantBranding()->save($values->withName(BrandName::fromString('Acme Corp')));
        $kept = $this->tenantBranding()->find();

        self::assertSame('Acme Corp', $kept->name?->value);
        self::assertSame('#0f766e', $kept->accentColor?->hex);
        self::assertSame('#f7f4ee', $kept->lightBackground?->hex);
        self::assertSame('#101a14', $kept->darkBackground?->hex);
        self::assertSame($logo->version, $kept->logoVersion);
        self::assertSame($logo->content, $this->tenantBranding()->logo()?->content);

        self::assertTrue($this->tenantBranding()->deleteLogo());
        self::assertFalse($this->tenantBranding()->deleteLogo(), 'Gone already.');
        self::assertNull($this->tenantBranding()->find()->logoVersion);
        self::assertSame('Acme Corp', $this->tenantBranding()->find()->name?->value);

        $this->tenantBranding()->save(Branding::none());
        self::assertNull($this->tenantBranding()->find()->styleVersion(), 'Every value cleared.');
    }

    #[Test]
    public function theTenantsOwnStylesheetIsKeptAndTakenAway(): void
    {
        $css = CustomCss::restore(".clavia-card {\n\tborder-radius: 4px;\n}");
        self::assertNull($this->tenantBranding()->css());

        $this->tenantBranding()->saveCss($css);
        $this->tenantBranding()->save(Branding::none()->withName(BrandName::fromString('Acme')));

        self::assertSame($css->text, $this->tenantBranding()->css()?->text);
        self::assertSame($css->version, $this->tenantBranding()->find()->cssVersion);
        $this->tenantBranding()->saveCss(null);
        self::assertNull($this->tenantBranding()->css());
        self::assertNull($this->tenantBranding()->find()->cssVersion);
        self::assertSame('Acme', $this->tenantBranding()->find()->name?->value);
    }

    #[Test]
    public function aLogoSavedFirstMakesTheTenantsRow(): void
    {
        $logo = Logo::fromBytes(TestImages::png());

        $this->tenantBranding()->saveLogo($logo);

        self::assertSame($logo->version, $this->tenantBranding()->find()->logoVersion);
        self::assertNull($this->tenantBranding()->find()->name);
    }
}
