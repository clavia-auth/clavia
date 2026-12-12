<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Oidc\Keys\NoSigningKeyToRevoke;
use Clavia\Application\Oidc\Keys\RotateAndRevokeSigningKey;
use Clavia\Application\Oidc\Keys\RotateSigningKey;
use Clavia\Application\Port\EncryptionUnavailable;
use DateTimeInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(
    name: 'keys:rotate',
    description: 'Promote the next signing key, keeping the old one published, and make a new next key '
        . '(postgres backend).',
)]
final class RotateSigningKeyCommand extends Command
{
    public function __construct(
        private readonly RotateSigningKey $rotate,
        private readonly RotateAndRevokeSigningKey $rotateAndRevoke,
    ) {
        parent::__construct();
    }

    #[\Override]
    protected function configure(): void
    {
        $this->addOption(
            'revoke',
            null,
            InputOption::VALUE_NONE,
            'Rotate and revoke, for a key that may be compromised: a fresh key signs, and the active and next keys '
            . 'leave the JWKS at once, with every JWT access token the active key signed.',
        );
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $revoke = $input->getOption('revoke') === true;
        try {
            $rotation = $revoke ? ($this->rotateAndRevoke)() : ($this->rotate)();
        } catch (NoSigningKeyToRevoke | EncryptionUnavailable $refusal) {
            $output->writeln('<error>' . $refusal->getMessage() . '</error>');

            return Command::FAILURE;
        }

        $output->writeln(sprintf('Signing key %s is now active.', $rotation->active->kid()));

        foreach ($rotation->revoked as $key) {
            $output->writeln(sprintf(
                'Signing key %s (was %s) is revoked: out of the JWKS now. Relying parties that cached the JWKS '
                . 'keep it until their copy expires, at most an hour.',
                $key->kid(),
                $key->activatedAt() === null ? 'next' : 'active',
            ));
        }
        $retired = $rotation->retired;
        $until = $retired?->publishedUntil();
        if ($retired !== null && $until !== null) {
            $output->writeln(sprintf(
                'Signing key %s is retired and stays in the JWKS until %s.',
                $retired->kid(),
                $until->format(DateTimeInterface::RFC3339),
            ));
        } elseif (! $revoke) {
            $output->writeln('There was no active key to retire.');
        }
        $output->writeln(sprintf(
            'Signing key %s is the next key: published from now on, it signs once the next rotation promotes it.',
            $rotation->next->kid(),
        ));

        return Command::SUCCESS;
    }
}
