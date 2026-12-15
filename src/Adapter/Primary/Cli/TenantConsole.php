<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Tenancy\ResolveTenant;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Tenancy\TenantIdentity;
use Symfony\Component\Console\Application;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputDefinition;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\ConsoleOutputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * `bin/clavia`: every command runs in one tenant's scope (docs/design/multi-tenancy.md §5.2).
 *
 * `--tenant=<slug>` names the tenant, on any command; without it the command works in the system
 * tenant, as every command did before tenants. A slug no tenant has stops the command before it
 * runs, with exit status 64 (`EX_USAGE`, sysexits(3)).
 */
final class TenantConsole extends Application
{
    public const string OPTION = 'tenant';

    /** sysexits(3): the command was used incorrectly. */
    private const int EX_USAGE = 64;

    public function __construct(
        string $name,
        string $version,
        private readonly ResolveTenant $resolve,
        private readonly TenantScope $scope,
    ) {
        parent::__construct($name, $version);
    }

    #[\Override]
    protected function getDefaultInputDefinition(): InputDefinition
    {
        $definition = parent::getDefaultInputDefinition();
        $definition->addOption(new InputOption(
            self::OPTION,
            null,
            InputOption::VALUE_REQUIRED,
            'The tenant to work in, by its slug (the system tenant when absent)',
        ));

        return $definition;
    }

    #[\Override]
    protected function doRunCommand(Command $command, InputInterface $input, OutputInterface $output): int
    {
        /** @var mixed $slug */
        $slug = $input->getParameterOption('--' . self::OPTION, null, true);
        if ($slug === null) {
            $tenant = TenantIdentity::system();
        } else {
            $tenant = is_string($slug) ? $this->resolve->bySlug($slug) : null;
            if ($tenant === null) {
                $errors = $output instanceof ConsoleOutputInterface ? $output->getErrorOutput() : $output;
                $errors->writeln('<error>No tenant has that slug.</error>');

                return self::EX_USAGE;
            }
        }

        return $this->scope->within($tenant, fn (): int => parent::doRunCommand($command, $input, $output));
    }
}
