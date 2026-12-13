<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Oidc\Keys\EncryptionKeyAlreadyActive;
use Clavia\Application\Oidc\Keys\GenerateEncryptionKeys;
use Clavia\Application\Oidc\Keys\NextEncryptionKeyAlreadyPrepared;
use Clavia\Application\Oidc\Keys\PrepareNextEncryptionKey;
use Clavia\Application\Port\EncryptionUnavailable;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(
    name: 'encryption-keys:generate',
    description: 'Create the first encryption key for request objects and a next key, or with --next a next key '
        . 'alone (postgres backend).',
)]
final class GenerateEncryptionKeysCommand extends Command
{
    public function __construct(
        private readonly GenerateEncryptionKeys $generate,
        private readonly PrepareNextEncryptionKey $prepare,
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
            'Make a next key only: published from now on, promoted by the next rotation.',
        );
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            if ($input->getOption('next') === true) {
                $next = ($this->prepare)();
                $output->writeln(sprintf(
                    'Created next encryption key %s. It is published from now on, and clients may encrypt to it.',
                    $next->kid(),
                ));

                return Command::SUCCESS;
            }
            $key = ($this->generate)();
        } catch (EncryptionKeyAlreadyActive | NextEncryptionKeyAlreadyPrepared | EncryptionUnavailable $refusal) {
            $output->writeln('<error>' . $refusal->getMessage() . '</error>');

            return Command::FAILURE;
        }
        $output->writeln(sprintf(
            'Created encryption key %s. Clients encrypt request objects to it from now on; a next key is published '
            . 'beside it (`clavia encryption-keys:list`).',
            $key->kid(),
        ));

        return Command::SUCCESS;
    }
}
