<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Management\Clients\KeySetUrlRefused;
use Clavia\Application\Tenancy\DashboardClientDeclined;
use Clavia\Application\Tenancy\RegisterDashboardClient;
use Clavia\Application\Tenancy\RegisterDashboardClients;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * `clavia dashboard:register [--include-system]` (#510): the dashboard's client, `clavia-dashboard`, in every tenant
 * but the system one, authenticated by the dashboard's key; in the one `--tenant` names alone; and, with
 * `--include-system`, the system tenant's too, moved off its secret once a dashboard that authenticates by key is
 * deployed. Safe to run again: it brings each client back to its shape.
 */
#[AsCommand(name: 'dashboard:register', description: "Register the dashboard's client in every tenant, by its key.")]
final class RegisterDashboardClientsCommand extends Command
{
    /** sysexits(3): configuration error. */
    private const int EX_CONFIG = 78;

    public function __construct(
        private readonly RegisterDashboardClients $everyTenant,
        private readonly RegisterDashboardClient $register,
    ) {
        parent::__construct();
    }

    #[\Override]
    protected function configure(): void
    {
        $this->addOption(
            'include-system',
            null,
            InputOption::VALUE_NONE,
            "Move the system tenant's dashboard client to the key too: deploy a dashboard that signs in by key first",
        );
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            if ($input->hasOption(TenantConsole::OPTION) && $input->getOption(TenantConsole::OPTION) !== null) {
                $made = ($this->register)();
                $output->writeln(
                    sprintf('%s %s.', $made ? 'Registered' : 'Updated', RegisterDashboardClient::CLIENT_ID),
                );

                return Command::SUCCESS;
            }
            $served = ($this->everyTenant)($input->getOption('include-system') === true);
        } catch (DashboardClientDeclined | KeySetUrlRefused $refused) {
            $output->writeln('<error>' . $refused->getMessage() . '</error>');

            return self::EX_CONFIG;
        }

        foreach ($served as [$tenant, $made]) {
            $output->writeln(sprintf(
                '%s %s in %s.',
                $made ? 'Registered' : 'Updated',
                RegisterDashboardClient::CLIENT_ID,
                $tenant->slug->value ?? 'the system tenant',
            ));
        }
        if ($served === []) {
            $output->writeln('No tenant but the system one, whose client moves with --include-system.');
        }

        return Command::SUCCESS;
    }
}
