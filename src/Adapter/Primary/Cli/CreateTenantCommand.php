<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Tenancy\CreateTenant;
use Clavia\Application\Tenancy\SystemTenantRequired;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\InvalidValue;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * `clavia tenants:create <slug> <name> [--administrator=<email>]` (docs/design/multi-tenancy.md §6.3): makes a
 * tenant, from the system tenant, and prints its bootstrap client's secret this once.
 */
#[AsCommand(name: 'tenants:create', description: 'Make a tenant, and print its bootstrap client once.')]
final class CreateTenantCommand extends Command
{
    /** sysexits(3): the input data was incorrect. */
    private const int EX_DATAERR = 65;

    /** sysexits(3): the command was used incorrectly (`--tenant`). */
    private const int EX_USAGE = 64;

    public function __construct(private readonly CreateTenant $create)
    {
        parent::__construct();
    }

    #[\Override]
    protected function configure(): void
    {
        $this
            ->addArgument('slug', InputArgument::REQUIRED, 'Its DNS label: auth.<slug>.<domain>; never changed')
            ->addArgument('name', InputArgument::REQUIRED, 'Its display name')
            ->addOption('administrator', null, InputOption::VALUE_REQUIRED, 'Invite this address as its administrator');
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        /** @var string $slug */
        $slug = $input->getArgument('slug');
        /** @var string $name */
        $name = $input->getArgument('name');
        /** @var string|null $administrator */
        $administrator = $input->getOption('administrator');

        try {
            $created = ($this->create)($slug, $name, $administrator, '127.0.0.1');
        } catch (InvalidValue | AlreadyExists $refused) {
            $output->writeln('<error>' . $refused->getMessage() . '</error>');

            return self::EX_DATAERR;
        } catch (SystemTenantRequired $refused) {
            $output->writeln('<error>' . $refused->getMessage() . '</error>');

            return self::EX_USAGE;
        }

        $output->writeln(sprintf('Tenant %s made: %s', $slug, $created->hosts->issuer));
        $hosts = $created->hosts;
        $output->writeln(sprintf('  hosts           %s, %s', $hosts->authHost, $hosts->managementHost));
        $output->writeln('  bootstrap client ' . $created->bootstrapClient->client->id->value);
        $output->writeln('  client secret    ' . $created->bootstrapClient->secret . '  (shown this once)');
        if ($created->invitation !== null) {
            $output->writeln('  invitation       ' . $created->invitation->value);
        }

        return Command::SUCCESS;
    }
}
