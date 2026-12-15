<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Management\Conflict;
use Clavia\Application\Tenancy\DeleteTenant;
use Clavia\Application\Tenancy\ReadTenants;
use Clavia\Application\Tenancy\SystemTenantRequired;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * `clavia tenants:delete <slug> --confirm`: deletes a tenant and every row of it, then its OpenFGA stores. Without
 * `--confirm` nothing is deleted, as without `?confirm=delete` over HTTP.
 */
#[AsCommand(name: 'tenants:delete', description: 'Delete a tenant and everything of it.')]
final class DeleteTenantCommand extends Command
{
    /** sysexits(3): the command was used incorrectly. */
    private const int EX_USAGE = 64;

    public function __construct(private readonly DeleteTenant $delete, private readonly ReadTenants $read)
    {
        parent::__construct();
    }

    #[\Override]
    protected function configure(): void
    {
        $this
            ->addArgument('slug', InputArgument::REQUIRED, 'The tenant to delete')
            ->addOption('confirm', null, InputOption::VALUE_NONE, 'Delete it: accounts, clients, tokens, keys, trail');
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        /** @var string $slug */
        $slug = $input->getArgument('slug');
        if ($input->getOption('confirm') !== true) {
            $output->writeln('<error>Nothing deleted: add --confirm to delete the tenant and every row of it.</error>');

            return self::EX_USAGE;
        }
        try {
            $tenant = $this->read->bySlug($slug);
        } catch (SystemTenantRequired $refused) {
            $output->writeln('<error>' . $refused->getMessage() . '</error>');

            return self::EX_USAGE;
        }
        if ($tenant === null) {
            $output->writeln('<error>No tenant has that slug.</error>');

            return self::EX_USAGE;
        }
        try {
            ($this->delete)($tenant->tenant->id);
        } catch (Conflict $refused) {
            $output->writeln('<error>' . $refused->getMessage() . '</error>');

            return self::EX_USAGE;
        }
        $output->writeln(sprintf('Tenant %s deleted.', $slug));

        return Command::SUCCESS;
    }
}
