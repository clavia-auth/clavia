<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Oidc\Keys\RevokeSigningKey;
use Clavia\Application\Oidc\Keys\SigningKeyNotFound;
use Clavia\Application\Oidc\Keys\SigningKeyStillInUse;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(
    name: 'keys:revoke',
    description: 'Withdraw a retired signing key at once, with every JWT access token it signed (postgres backend).',
)]
final class RevokeSigningKeyCommand extends Command
{
    public function __construct(private readonly RevokeSigningKey $revoke)
    {
        parent::__construct();
    }

    #[\Override]
    protected function configure(): void
    {
        $this->addArgument('kid', InputArgument::REQUIRED, 'The key to revoke, as `clavia keys:list` names it.');
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $kid = $input->getArgument('kid');
        if (! is_string($kid) || $kid === '') {
            $output->writeln('<error>Name the key to revoke by its kid.</error>');

            return Command::FAILURE;
        }

        try {
            $revoked = ($this->revoke)($kid)->key;
        } catch (SigningKeyNotFound | SigningKeyStillInUse $refusal) {
            $output->writeln('<error>' . $refusal->getMessage() . '</error>');

            return Command::FAILURE;
        }

        $output->writeln(sprintf(
            'Signing key %s is revoked: out of the JWKS now, and the JWT access tokens it signed are refused. '
            . 'Relying parties that cached the JWKS keep it until their copy expires, at most an hour.',
            $revoked->kid(),
        ));

        return Command::SUCCESS;
    }
}
