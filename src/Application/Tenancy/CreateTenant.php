<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Application\Audit\AuditContext;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\MailUnavailable;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Management\Users\PasswordLinkSent;
use Clavia\Application\Management\Users\SendPasswordLink;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\RandomSource;
use Clavia\Domain\Tenancy\Event\TenantCreated;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantRepository;
use Clavia\Domain\Tenancy\TenantSlug;

/**
 * Make a tenant (docs/design/multi-tenancy.md §5.3), from the system tenant's scope.
 *
 * One transaction: the tenant's row and `TenantCreated`, in the system tenant's trail; then, in the new
 * tenant's scope, what it starts with ({@see TenantSetUp}), recorded in its own trail as the system's acts,
 * since the operator is nobody there. A failure anywhere leaves nothing. After the commit, the administrator,
 * if one was named, is mailed an invitation from the new tenant (its link on the tenant's own sign-in host);
 * a mail that cannot go is said, never a failure of the tenant.
 */
final readonly class CreateTenant
{
    public function __construct(
        private TenantRepository $tenants,
        private TenantScope $scope,
        private TenantSetUp $setUp,
        private ReadTenants $read,
        private SendPasswordLink $invite,
        private TransactionManager $transactions,
        private DomainEvents $events,
        private AuditContext $audit,
        private Clock $clock,
        private RandomSource $random,
    ) {
    }

    /**
     * @param string|null $administrator The address of the tenant's first administrator, invited by mail.
     * @param string      $clientAddress The operator's address, which the invitation's send limit counts.
     *
     * @throws SystemTenantRequired Outside the system tenant's scope.
     * @throws InvalidValue         A malformed or reserved slug, a name or an address that cannot be one.
     * @throws AlreadyExists        When another tenant has the slug.
     */
    public function __invoke(string $slug, string $name, ?string $administrator, string $clientAddress): CreatedTenant
    {
        if (! $this->scope->current()->isSystem()) {
            throw new SystemTenantRequired();
        }
        $tenant = Tenant::create(
            TenantSlug::fromString($slug),
            TenantName::fromString($name),
            $this->clock,
            $this->random,
        );

        /** @var array{\Clavia\Application\Clients\RegisteredMachineClient, UserId|null} $made */
        $made = $this->transactions->transactional(function () use ($tenant, $administrator): array {
            $this->tenants->add($tenant);
            $this->events->dispatch(new TenantCreated($tenant));

            return $this->scope->within(
                $tenant->identity(),
                fn (): array => $this->audit->asTheSystem(fn (): array => ($this->setUp)($administrator)),
            );
        });
        [$bootstrap, $account] = $made;

        return new CreatedTenant(
            $tenant,
            $this->read->describe($tenant)->hosts,
            $bootstrap,
            $account === null ? null : $this->invite($tenant, $account, $clientAddress),
        );
    }

    private function invite(Tenant $tenant, UserId $account, string $clientAddress): Invitation
    {
        try {
            $sent = $this->scope->within(
                $tenant->identity(),
                fn (): mixed => $this->audit->asTheSystem(fn (): mixed => ($this->invite)($account, $clientAddress)),
            );
        } catch (MailUnavailable) {
            // The tenant is made, and the mailer logged why: the operator sends it again with the tenant's API.
            return Invitation::Failed;
        }

        return $sent instanceof PasswordLinkSent ? Invitation::Sent : Invitation::Failed;
    }
}
