<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Clients\Registration\PurgedRegistrations;
use Clavia\Application\Clients\Registration\PurgeUnusedRegistrations;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Deletes the self-registered clients never issued a token past
 * `CLAVIA_CLIENT_REGISTRATION_UNUSED_LIFETIME`. Meant for a daily scheduler, like `audit:purge`.
 */
#[AsCommand(
    name: 'clients:purge-unused',
    description: 'Delete the self-registered clients never issued a token, past their lifetime.',
)]
final class PurgeUnusedClientsCommand extends Command
{
    /** The run's budget across the tenants, once a day: the next day's run starts where it stopped. */
    private const int BUDGET_SECONDS = 600;

    public function __construct(
        private readonly PurgeUnusedRegistrations $purge,
        private readonly TenantWorker $tenants,
    ) {
        parent::__construct();
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $served = $this->tenants->run(
            'clients:purge-unused',
            self::BUDGET_SECONDS,
            $input,
            $output,
            fn (): PurgedRegistrations => ($this->purge)(),
        );
        $purged = array_reduce(
            $served->results,
            static fn (PurgedRegistrations $sum, PurgedRegistrations $one): PurgedRegistrations => $sum->plus($one),
            PurgedRegistrations::none(),
        );
        $status = $served->failures === [] ? Command::SUCCESS : Command::FAILURE;
        if ($purged->total() === 0) {
            $output->writeln('No self-registered client is unused past its lifetime.');

            return $status;
        }
        $output->writeln(sprintf(
            'Deleted %d self-registered client%s: %d let in by a token and never used, %d nobody vetted and '
            . 'never used, %d nobody vetted and idle.',
            $purged->total(),
            $purged->total() === 1 ? '' : 's',
            $purged->unused,
            $purged->openUnused,
            $purged->openIdle,
        ));

        return $status;
    }
}
