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
use Clavia\Application\Management\Provisioning\GrantClientAccess;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\ResourceServer\SubjectType;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\ScopeSet;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * The only way to grant a system API: the Management API writes grants for a person only, and
 * never on a system API (docs/design/client-grants.md), since a grant there administers this
 * deployment. Replaces the client's grant on that API — it states what the client should hold,
 * so fewer scopes take the others away, and the client's tokens there are revoked.
 *
 * With `--for-people`, the user grant instead (docs/design/user-grants.md §5.5): what an application may
 * carry for the people it acts for, read once the API admits only granted applications
 * (`apis:user-access`).
 */
#[AsCommand(
    name: 'clients:grant',
    description: 'Set the scopes a client may request from an API, as itself or, with --for-people, for people.',
)]
final class GrantClientAccessCommand extends Command
{
    /**
     * @param CurrentHosts $tenant Whose Management API's identifier is the default `--audience`, and whose issuer
     *                            the token request printed at the end goes to.
     */
    public function __construct(
        private readonly GrantClientAccess $grant,
        private readonly CurrentHosts $tenant,
    ) {
        parent::__construct();
    }

    #[\Override]
    protected function configure(): void
    {
        $this
            ->addArgument('client_id', InputArgument::REQUIRED, 'The client to grant access to.')
            ->addOption(
                'audience',
                null,
                InputOption::VALUE_REQUIRED,
                'The API identifier. Defaults to the Management API.',
            )
            ->addOption(
                'scope',
                null,
                InputOption::VALUE_REQUIRED,
                'Space-separated scopes. Defaults to every permission the API defines; "" grants none.',
            )
            ->addOption(
                'for-people',
                null,
                InputOption::VALUE_NONE,
                'Set the user grant: what the application may carry when it acts for a person.',
            );
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        /** @var string $clientId */
        $clientId = $input->getArgument('client_id');
        /** @var mixed $audience */
        $audience = $input->getOption('audience');
        $managementApi = $this->tenant->hosts()->managementApiAudience;
        $identifier = is_string($audience) && $audience !== '' ? $audience : $managementApi;
        /** @var mixed $scope */
        $scope = $input->getOption('scope');
        $forPeople = $input->getOption('for-people') === true;

        try {
            $grant = ($this->grant)(
                ClientId::fromString($clientId),
                Audience::fromString($identifier),
                is_string($scope) ? ScopeSet::fromString($scope) : null,
                $forPeople ? SubjectType::User : SubjectType::Client,
            );
        } catch (NotFound | InvalidValue $refusal) {
            $output->writeln('<error>' . $refusal->getMessage() . '</error>');
            if ($refusal instanceof NotFound && $identifier === $managementApi) {
                $output->writeln('If the API is the one missing, run `clavia management-api:register` first.');
            }

            return Command::FAILURE;
        }

        $output->writeln(
            sprintf($forPeople ? 'Granted %s on %s, for people:' : 'Granted %s on %s:', $clientId, $identifier),
            OutputInterface::OUTPUT_RAW,
        );
        $output->writeln('  ' . ($grant->scopes->isEmpty() ? '(no scopes)' : $grant->scopes->toString()));
        $output->writeln('');
        if ($forPeople) {
            $output->writeln(sprintf(
                'Read once the API admits only granted applications: `clavia apis:user-access %s granted`.',
                $identifier,
            ), OutputInterface::OUTPUT_RAW);

            return Command::SUCCESS;
        }
        $output->writeln('Request a token for it with:');
        $output->writeln('');
        $output->writeln("  curl -s {$this->tenant->hosts()->issuer}/oauth2/token \\", OutputInterface::OUTPUT_RAW);
        $output->writeln("    -u '{$clientId}:<client_secret>' \\", OutputInterface::OUTPUT_RAW);
        $output->writeln('    -d grant_type=client_credentials \\', OutputInterface::OUTPUT_RAW);
        $output->writeln("    -d audience={$identifier}", OutputInterface::OUTPUT_RAW);

        return Command::SUCCESS;
    }
}
