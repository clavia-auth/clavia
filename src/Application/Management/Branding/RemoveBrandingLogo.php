<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Branding;

use Clavia\Application\Management\NotFound;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Branding\Event\BrandingChanged;
use Clavia\Domain\Branding\TenantBrandingRepository;

/** `DELETE /api/v1/branding/logo`: the tenant's pages show Clavia's logo again, or an application's. */
final readonly class RemoveBrandingLogo
{
    public function __construct(
        private TenantBrandingRepository $branding,
        private TenantScope $scope,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /** @throws NotFound When the tenant set no logo. */
    public function __invoke(): void
    {
        $this->transactions->transactional(function (): void {
            if (! $this->branding->deleteLogo()) {
                throw NotFound::of('logo');
            }
            $this->events->dispatch(new BrandingChanged($this->scope->current()->id, ['logo']));
        });
    }
}
