<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Branding;

use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Branding\Event\BrandingChanged;
use Clavia\Domain\Branding\TenantBranding;
use Clavia\Domain\Branding\TenantBrandingRepository;
use Clavia\Domain\Client\ColorScheme;

/**
 * `PATCH /api/v1/branding`: the tenant's name, accent colour and page backgrounds on its sign-in pages, changed on
 * the look as it is then (held until the change is saved), and announced by the values that moved. Changing
 * nothing records nothing.
 */
final readonly class UpdateBranding
{
    public function __construct(
        private TenantBrandingRepository $branding,
        private TenantScope $scope,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    public function __invoke(BrandingChanges $changes): TenantBranding
    {
        return $this->transactions->transactional(function () use ($changes): TenantBranding {
            $current = $this->branding->lockForChange();
            $changed = $current;
            if ($changes->changesName) {
                $changed = $changed->withName($changes->name);
            }
            if ($changes->changesAccentColor) {
                $changed = $changed->withAccentColor($changes->accentColor);
            }
            if ($changes->changesLightBackground) {
                $changed = $changed->withBackground(ColorScheme::Light, $changes->lightBackground);
            }
            if ($changes->changesDarkBackground) {
                $changed = $changed->withBackground(ColorScheme::Dark, $changes->darkBackground);
            }
            $fields = $changed->differences($current);
            if ($fields === []) {
                return $current;
            }
            $this->branding->save($changed);
            $this->events->dispatch(new BrandingChanged($this->scope->current()->id, $fields));

            return $changed;
        });
    }
}
