<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Oidc\Keys\RotateEncryptionKey;
use Clavia\Application\Port\EncryptionUnavailable;
use DateTimeInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(
    name: 'encryption-keys:rotate',
    description: 'Promote the next encryption key, retire the active one for its grace, and make a new next key '
        . '(postgres backend).',
)]
final class RotateEncryptionKeyCommand extends Command
{
    public function __construct(private readonly RotateEncryptionKey $rotate)
    {
        parent::__construct();
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            $rotation = ($this->rotate)();
        } catch (EncryptionUnavailable $refusal) {
            $output->writeln('<error>' . $refusal->getMessage() . '</error>');

            return Command::FAILURE;
        }
        $output->writeln(sprintf('Encryption key %s is now active.', $rotation->active->kid()));
        $until = $rotation->retired?->decryptsUntil();
        if ($rotation->retired !== null && $until !== null) {
            $output->writeln(sprintf(
                'Encryption key %s is retired: out of the JWKS now, it still decrypts until %s.',
                $rotation->retired->kid(),
                $until->format(DateTimeInterface::RFC3339),
            ));
        } else {
            $output->writeln('There was no active key to retire.');
        }
        $output->writeln(sprintf(
            'Encryption key %s is the next key: published from now on, it takes over at the next rotation.',
            $rotation->next->kid(),
        ));

        return Command::SUCCESS;
    }
}
