<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Oidc\Keys\GenerateSigningKey;
use Clavia\Application\Oidc\Keys\NextSigningKeyAlreadyPrepared;
use Clavia\Application\Oidc\Keys\PrepareNextSigningKey;
use Clavia\Application\Oidc\Keys\SigningKeyAlreadyActive;
use Clavia\Application\Port\EncryptionUnavailable;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(
    name: 'keys:generate',
    description: 'Create the first signing key and a next key, or with --next a next key alone (postgres backend).',
)]
final class GenerateSigningKeyCommand extends Command
{
    public function __construct(
        private readonly GenerateSigningKey $generate,
        private readonly PrepareNextSigningKey $prepare,
    ) {
        parent::__construct();
    }

    #[\Override]
    protected function configure(): void
    {
        $this->addOption(
            'next',
            null,
            InputOption::VALUE_NONE,
            'Make a next key only, for a server that has an active key and none: published from now on, '
            . 'promoted by the next rotation.',
        );
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if ($input->getOption('next') === true) {
            try {
                $next = ($this->prepare)()->key;
            } catch (NextSigningKeyAlreadyPrepared | EncryptionUnavailable $refusal) {
                $output->writeln('<error>' . $refusal->getMessage() . '</error>');

                return Command::FAILURE;
            }
            $output->writeln(sprintf(
                'Created next signing key %s (%s). It is published from now on, and signs once a rotation '
                . 'promotes it.',
                $next->kid(),
                $next->algorithm()->value,
            ));

            return Command::SUCCESS;
        }

        try {
            $key = ($this->generate)();
        } catch (SigningKeyAlreadyActive | EncryptionUnavailable $refusal) {
            $output->writeln('<error>' . $refusal->getMessage() . '</error>');

            return Command::FAILURE;
        }

        $output->writeln(sprintf(
            'Created signing key %s (%s). It signs from now on; a next key is published beside it '
            . '(`clavia keys:list`).',
            $key->kid(),
            $key->algorithm()->value,
        ));

        return Command::SUCCESS;
    }
}
