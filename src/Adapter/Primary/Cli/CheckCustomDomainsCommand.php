<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Tenancy\CustomDomains\CheckCustomDomains;
use Clavia\Application\Tenancy\CustomDomains\DomainsChecked;
use DateTimeImmutable;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Looks for the `TXT` record of every custom domain serving a tenant, and switches off those whose record stayed
 * missing for seven days (docs/design/multi-tenancy-organisations.md §5.4). Meant for a daily scheduler, like
 * `audit:purge`; with custom domains off it does nothing.
 */
#[AsCommand(
    name: 'domains:check',
    description: 'Look for every custom domain\'s TXT record, and switch off those missing for seven days.',
)]
final class CheckCustomDomainsCommand extends Command
{
    /** The run's budget across the tenants, once a day: the next day's run starts where it stopped. */
    private const int BUDGET_SECONDS = 600;

    public function __construct(
        private readonly CheckCustomDomains $check,
        private readonly TenantWorker $tenants,
    ) {
        parent::__construct();
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $served = $this->tenants->run(
            'domains:check',
            self::BUDGET_SECONDS,
            $input,
            $output,
            fn (?DateTimeImmutable $until): DomainsChecked => ($this->check)($until),
        );
        $checked = array_reduce(
            $served->results,
            static fn (DomainsChecked $sum, DomainsChecked $one): DomainsChecked => $sum->plus($one),
            DomainsChecked::none(),
        );
        $output->writeln(sprintf(
            'Checked %d custom domain%s: %d missing its record, %d switched off.',
            $checked->checked,
            $checked->checked === 1 ? '' : 's',
            $checked->failing,
            $checked->lapsed,
        ));

        return $served->failures === [] ? Command::SUCCESS : Command::FAILURE;
    }
}
