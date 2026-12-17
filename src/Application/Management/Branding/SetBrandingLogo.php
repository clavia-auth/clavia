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
use Clavia\Domain\Branding\Logo;
use Clavia\Domain\Branding\TenantBrandingRepository;
use Clavia\Domain\Shared\InvalidValue;

/**
 * `PUT /api/v1/branding/logo`: the tenant's logo on its sign-in pages, in place of Clavia's. The image is held to
 * {@see Logo}'s rules by its content, whatever the request says.
 */
final readonly class SetBrandingLogo
{
    public function __construct(
        private TenantBrandingRepository $branding,
        private TenantScope $scope,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /** @throws InvalidValue When it is not a PNG, JPEG or WebP image within the bounds. */
    public function __invoke(string $image): Logo
    {
        $logo = Logo::fromBytes($image);
        $this->transactions->transactional(function () use ($logo): void {
            $this->branding->saveLogo($logo);
            $this->events->dispatch(new BrandingChanged($this->scope->current()->id, ['logo']));
        });

        return $logo;
    }
}
