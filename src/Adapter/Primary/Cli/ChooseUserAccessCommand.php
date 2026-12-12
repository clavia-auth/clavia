<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Management\NotFound;
use Clavia\Application\Management\Provisioning\ChooseUserAccess;
use Clavia\Domain\ResourceServer\UserAccess;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\InvalidValue;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Which applications may act for people on an API (docs/design/user-grants.md §5.5): every one that may
 * otherwise name it (`all`), or only those holding a user grant there (`granted`). The only way for a system
 * API: the Management API refuses theirs.
 */
#[AsCommand(
    name: 'apis:user-access',
    description: 'Choose which applications may act for people on an API: all, or only granted ones.',
)]
final class ChooseUserAccessCommand extends Command
{
    public function __construct(private readonly ChooseUserAccess $choose)
    {
        parent::__construct();
    }

    #[\Override]
    protected function configure(): void
    {
        $this
            ->addArgument('identifier', InputArgument::REQUIRED, 'The API, by identifier.')
            ->addArgument('policy', InputArgument::REQUIRED, '`all` or `granted`.');
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        /** @var string $identifier */
        $identifier = $input->getArgument('identifier');
        /** @var string $policy */
        $policy = $input->getArgument('policy');
        $access = UserAccess::tryFrom($policy);
        if ($access === null) {
            $output->writeln("<error>The policy is 'all' or 'granted'.</error>");

            return Command::INVALID;
        }

        try {
            $revoked = ($this->choose)(Audience::fromString($identifier), $access);
        } catch (NotFound | InvalidValue $refusal) {
            $output->writeln('<error>' . $refusal->getMessage() . '</error>');

            return Command::FAILURE;
        }

        $output->writeln(
            $access === UserAccess::Granted
                ? sprintf('Only applications holding a user grant may now act for people on %s.', $identifier)
                : sprintf('Every application may now act for people on %s.', $identifier),
            OutputInterface::OUTPUT_RAW,
        );
        if ($revoked > 0) {
            $output->writeln(sprintf('Revoked %d token(s) held there by applications without one.', $revoked));
        }

        return Command::SUCCESS;
    }
}
