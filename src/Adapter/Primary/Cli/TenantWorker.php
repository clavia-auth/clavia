<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Tenancy\EveryTenant;
use Clavia\Application\Tenancy\TenantsServed;
use DateTimeImmutable;
use Psr\Log\LoggerInterface;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\ConsoleOutputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * How a worker command reaches the tenants (docs/design/multi-tenancy.md §5.2): the one `--tenant` names, as
 * {@see TenantConsole} has scoped it, with the worker's own budget; without it, every tenant in turn through
 * {@see EveryTenant}, within one budget for the run. A tenant's failure is logged by tenant id, with what was
 * thrown, and said on stderr by id alone; the others are served all the same.
 */
final readonly class TenantWorker
{
    public function __construct(private EveryTenant $everyTenant, private LoggerInterface $logger)
    {
    }

    /**
     * @template T
     *
     * @param positive-int                    $budgetSeconds The whole run's, across the tenants.
     * @param callable(?DateTimeImmutable): T $work          One tenant's part: given the run's deadline, or null
     *                                                       for the one tenant `--tenant` names.
     *
     * @return TenantsServed<T>
     */
    public function run(
        string $worker,
        int $budgetSeconds,
        InputInterface $input,
        OutputInterface $output,
        callable $work,
    ): TenantsServed {
        if ($input->hasOption(TenantConsole::OPTION) && $input->getOption(TenantConsole::OPTION) !== null) {
            return new TenantsServed([$work(null)], [], 0);
        }

        $served = $this->everyTenant->serve($worker, $budgetSeconds, $work);
        $errors = $output instanceof ConsoleOutputInterface ? $output->getErrorOutput() : $output;
        foreach ($served->failures as $failure) {
            $tenant = $failure->tenant->id->value;
            $this->logger->error('{worker} failed in tenant {tenant}; the other tenants were served.', [
                'worker' => $worker,
                'tenant' => $tenant,
                'exception' => $failure->failure,
            ]);
            $errors->writeln(sprintf('<error>Failed in tenant %s (logged); the others were served.</error>', $tenant));
        }
        if ($served->notReached > 0) {
            $output->writeln(sprintf(
                'Out of time: %d tenant%s left for the next run, which starts with them.',
                $served->notReached,
                $served->notReached === 1 ? '' : 's',
            ));
        }

        return $served;
    }
}
