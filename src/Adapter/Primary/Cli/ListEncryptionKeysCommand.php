<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Oidc\Keys\ListEncryptionKeys;
use DateTimeInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(
    name: 'encryption-keys:list',
    description: 'List the encryption keys for request objects, whether each is published and still decrypts.',
)]
final class ListEncryptionKeysCommand extends Command
{
    public function __construct(private readonly ListEncryptionKeys $list)
    {
        parent::__construct();
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $rows = [];
        foreach (($this->list)() as $listed) {
            $until = $listed->key->decryptsUntil();
            $decrypts = $until === null ? 'yes' : 'until ' . $until->format(DateTimeInterface::RFC3339);
            $rows[] = [
                $listed->key->kid(),
                $listed->key->status()->value,
                $listed->key->createdAt->format(DateTimeInterface::RFC3339),
                $listed->published ? 'yes' : 'no',
                $listed->decrypts ? $decrypts : 'no',
            ];
        }
        if ($rows === []) {
            $output->writeln('No encryption key yet: run `clavia encryption-keys:generate`.');

            return Command::SUCCESS;
        }
        new Table($output)->setHeaders(['kid', 'status', 'created', 'published', 'decrypts'])->setRows($rows)->render();

        return Command::SUCCESS;
    }
}
