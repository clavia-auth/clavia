<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Domain\Branding\Branding;
use Clavia\Domain\Branding\Logo;
use Clavia\Domain\Branding\OrganizationBrandingRepository;
use Clavia\Domain\Branding\PageBackground;
use Clavia\Domain\Client\AccentColor;
use Clavia\Domain\Client\ColorScheme;
use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationMetadata;
use Clavia\Domain\Organization\OrganizationName;
use Clavia\Domain\Organization\OrganizationRepository;
use ClaviaTest\Support\TestImages;
use DateTimeImmutable;
use LogicException;
use PHPUnit\Framework\Attributes\Test;

/** What every {@see OrganizationBrandingRepository} does, the double's and PostgreSQL's alike. */
trait OrganizationBrandingRepositoryContract
{
    abstract protected function organizationBranding(): OrganizationBrandingRepository;

    abstract protected function organizations(): OrganizationRepository;

    abstract protected function transactional(callable $work): mixed;

    #[Test]
    public function anOrganisationsLookIsKeptApartFromEveryOthers(): void
    {
        $initech = $this->brandedOrganization('org_INITECHAAAAAAAAA', 'initech');
        $globex = $this->brandedOrganization('org_GLOBEXAAAAAAAAAA', 'globex');
        $logo = Logo::fromBytes(TestImages::png(64, 32));

        $this->transactional(function () use ($initech, $logo): void {
            $look = $this->organizationBranding()->lockForChange($initech);
            self::assertNotNull($look);
            $this->organizationBranding()->save($initech, $look
                ->withAccentColor(AccentColor::fromString('#0f766e'))
                ->withBackground(ColorScheme::Dark, PageBackground::fromString('#101a14', ColorScheme::Dark)));
            $this->organizationBranding()->saveLogo($initech, $logo);
        });

        $kept = $this->organizationBranding()->find($initech);
        self::assertSame('#0f766e', $kept->accentColor?->hex);
        self::assertSame('#101a14', $kept->darkBackground?->hex);
        self::assertNull($kept->lightBackground);
        self::assertNull($kept->name, "An organisation's name is its display name.");
        self::assertSame($logo->version, $kept->logoVersion);
        self::assertSame($logo->content, $this->organizationBranding()->logo($initech)?->content);
        self::assertNull($this->organizationBranding()->find($globex)->styleVersion());
        self::assertNull($this->organizationBranding()->logo($globex));

        self::assertTrue($this->organizationBranding()->deleteLogo($initech));
        self::assertFalse($this->organizationBranding()->deleteLogo($initech));
        self::assertSame('#0f766e', $this->organizationBranding()->find($initech)->accentColor?->hex);
    }

    #[Test]
    public function anOrganisationThatDoesNotExistHasNoLookToChange(): void
    {
        $nobody = OrganizationId::fromString('org_NOBODYAAAAAAAAAA');

        self::assertNull($this->transactional(
            fn (): ?Branding => $this->organizationBranding()->lockForChange($nobody),
        ));
        self::assertNull($this->organizationBranding()->find($nobody)->styleVersion());
        self::assertFalse($this->organizationBranding()->deleteLogo($nobody));
    }

    #[Test]
    public function anOrganisationDeletedTakesItsLookAlong(): void
    {
        $initech = $this->brandedOrganization('org_INITECHAAAAAAAAA', 'initech');
        $this->transactional(function () use ($initech): void {
            $this->organizationBranding()->lockForChange($initech);
            $this->organizationBranding()->saveLogo($initech, Logo::fromBytes(TestImages::png()));
        });

        $this->organizations()->delete($initech);

        self::assertNull($this->organizationBranding()->find($initech)->logoVersion);
        self::assertNull($this->organizationBranding()->logo($initech));
    }

    #[Test]
    public function lockingAnOrganisationsLookOutsideATransactionIsRefused(): void
    {
        $initech = $this->brandedOrganization('org_INITECHAAAAAAAAA', 'initech');

        $this->expectException(LogicException::class);

        $this->organizationBranding()->lockForChange($initech);
    }

    private function brandedOrganization(string $id, string $name): OrganizationId
    {
        $organization = Organization::define(
            OrganizationId::fromString($id),
            OrganizationName::fromString($name),
            ucfirst($name),
            OrganizationMetadata::empty(),
            new DateTimeImmutable('2026-03-09T10:00:00Z'),
        );
        $this->organizations()->save($organization);

        return $organization->id;
    }
}
