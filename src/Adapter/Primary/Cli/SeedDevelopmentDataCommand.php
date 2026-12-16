<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Development\SeedDashboardClient;
use Clavia\Application\Development\SeedDevelopmentData;
use Clavia\Application\Development\SeedDevelopmentTenant;
use Clavia\Application\Development\SeedManagementAccess;
use Clavia\Application\Management\NotFound;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Application\Tenancy\DashboardClientDeclined;
use Clavia\Application\Tenancy\RegisterDashboardClients;
use Clavia\Domain\Shared\InvalidValue;
use LogicException;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * `clavia seed-dev` — seed a development user holding the Administrator role, a public
 * PKCE client, the Management API with a machine client, and the dashboard's client and
 * build configuration.
 *
 * Development only, and safe to run again: it creates what is missing and reports what
 * was already there.
 */
#[AsCommand(name: 'seed-dev', description: 'Seed development users, clients and the dashboard.')]
final class SeedDevelopmentDataCommand extends Command
{
    /**
     * @param string       $rootDomain The deployment's domain, for the default email address.
     * @param CurrentHosts $tenant     Whose issuer the sign-in URL printed at the end names, and whose
     *                                 management host the dashboard is served on.
     */
    public function __construct(
        private readonly SeedDevelopmentData $seed,
        private readonly SeedManagementAccess $seedManagementAccess,
        private readonly SeedDashboardClient $seedDashboard,
        private readonly SeedDevelopmentTenant $seedTenant,
        private readonly RegisterDashboardClients $dashboards,
        private readonly string $rootDomain,
        private readonly CurrentHosts $tenant,
    ) {
        parent::__construct();
    }

    #[\Override]
    protected function configure(): void
    {
        $this
            ->addOption(
                'email',
                null,
                InputOption::VALUE_REQUIRED,
                'Email of the development user. Defaults to dev@{CLAVIA_ROOT_DOMAIN}.',
            )
            ->addOption(
                'password',
                null,
                InputOption::VALUE_REQUIRED,
                'Password for the development user.',
                'devpassword',
            )
            ->addOption(
                'redirect-uri',
                null,
                InputOption::VALUE_REQUIRED,
                'Redirect URI to register.',
                'http://localhost:3000/callback',
            );
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $email = $this->option($input, 'email') ?? 'dev@' . $this->rootDomain;
        $password = $this->option($input, 'password') ?? 'devpassword';
        $redirectUri = $this->option($input, 'redirect-uri') ?? 'http://localhost:3000/callback';

        try {
            $seeded = ($this->seed)($email, $password, $redirectUri);
            $management = ($this->seedManagementAccess)($email);
            $dashboard = ($this->seedDashboard)($this->tenant->hosts()->managementHost);
            // A second tenant, made from the system tenant's scope alone (`seed-dev --tenant=acme` seeds acme).
            $acme = $this->tenant->hosts()->system ? ($this->seedTenant)($email) : null;
            // Every other tenant's dashboard client (#510), when the dashboard publishes keys to authenticate by.
            $dashboards = $this->tenant->hosts()->system ? $this->dashboards(...) : null;
        } catch (LogicException | InvalidValue | NotFound $refusal) {
            $output->writeln('<error>' . $refusal->getMessage() . '</error>');

            return Command::FAILURE;
        }

        $output->writeln($seeded->userCreated ? "Created user {$email}" : "User {$email} already exists");
        $output->writeln(
            $seeded->clientCreated
                ? "Created public client {$seeded->clientId->value}"
                : "Client {$seeded->clientId->value} already exists",
        );
        $output->writeln(match (true) {
            $seeded->signingKeyId === null => 'Signing keys are held by the signing backend',
            $seeded->signingKeyCreated => "Created signing key {$seeded->signingKeyId}",
            default => "Signing key {$seeded->signingKeyId} is already active",
        });
        if ($seeded->encryptionKeysCreated) {
            $output->writeln('Created the encryption keys request objects are encrypted to');
        }
        $output->writeln(
            "Registered the Management API as {$management->managementApi->value}",
            OutputInterface::OUTPUT_RAW,
        );
        if ($management->authorizationApi !== null) {
            $output->writeln(
                "Registered the Authorization API as {$management->authorizationApi->value}",
                OutputInterface::OUTPUT_RAW,
            );
        }
        $output->writeln(sprintf(
            '%s machine client %s, granted every management scope',
            $management->clientCreated ? 'Created' : 'Kept',
            $management->clientId->value,
        ));
        $output->writeln(sprintf("Gave %s the '%s' role", $email, SeedManagementAccess::ADMINISTRATOR_ROLE));
        $output->writeln(sprintf(
            '%s dashboard client %s',
            $dashboard->created ? 'Created' : 'Kept',
            $dashboard->clientId->value,
        ));
        if ($acme !== null) {
            $output->writeln(sprintf(
                'Created tenant %s at %s; bootstrap client %s, secret %s (shown this once)',
                SeedDevelopmentTenant::SLUG,
                $acme->hosts->issuer,
                $acme->bootstrapClient->client->id->value,
                $acme->bootstrapClient->secret,
            ), OutputInterface::OUTPUT_RAW);
            $output->writeln(sprintf(
                '%s is invited as its administrator: `clavia mail:outbox` has the link',
                $email,
            ), OutputInterface::OUTPUT_RAW);
        }
        if ($dashboards !== null) {
            $dashboards($output);
        }
        $output->writeln('');
        $output->writeln("The dashboard's .env.local (clavia-dashboard) for this deployment:");
        $output->writeln('');
        foreach ($this->dashboardSettings($management->managementApi->value) as $line) {
            $output->writeln('  ' . $line, OutputInterface::OUTPUT_RAW);
        }
        $output->writeln('');
        $output->writeln("Seeded. Sign in at {$this->tenant->hosts()->issuer}/auth/login as {$email} / {$password}");
        $output->writeln('Run `clavia authorize-url` to get a link that exercises the whole flow.');
        $output->writeln('Call the Management API with a token from:');
        $output->writeln('');
        $output->writeln("  curl -s {$this->tenant->hosts()->issuer}/oauth2/token \\", OutputInterface::OUTPUT_RAW);
        $output->writeln(
            sprintf("    -u '%s:%s' \\", $management->clientId->value, SeedManagementAccess::CLIENT_SECRET),
            OutputInterface::OUTPUT_RAW,
        );
        $output->writeln('    -d grant_type=client_credentials \\', OutputInterface::OUTPUT_RAW);
        $output->writeln("    -d audience={$management->managementApi->value}", OutputInterface::OUTPUT_RAW);

        return Command::SUCCESS;
    }

    /**
     * The settings the dashboard needs to reach this deployment: its development client's
     * credentials, and where the issuer, the Management API and the dashboard itself are.
     *
     * @return list<string>
     */
    private function dashboardSettings(string $managementApi): array
    {
        return [
            'CLAVIA_ISSUER=' . $this->tenant->hosts()->issuer,
            'CLAVIA_CLIENT_ID=' . SeedDashboardClient::CLIENT_ID,
            'CLAVIA_CLIENT_SECRET=' . SeedDashboardClient::CLIENT_SECRET,
            'CLAVIA_MANAGEMENT_API=' . $managementApi,
            'DASHBOARD_URL=' . SeedDashboardClient::url($this->tenant->hosts()->managementHost),
        ];
    }

    private function option(InputInterface $input, string $name): ?string
    {
        /** @var mixed $value */
        $value = $input->getOption($name);

        return is_string($value) && $value !== '' ? $value : null;
    }

    /** Each tenant's dashboard client but the system one's, or why there is none. */
    private function dashboards(OutputInterface $output): void
    {
        try {
            $served = ($this->dashboards)(false);
        } catch (DashboardClientDeclined) {
            $output->writeln('No dashboard client in the other tenants: CLAVIA_DASHBOARD_JWKS_URI names no keys.');

            return;
        }
        foreach ($served as [$tenant, $made]) {
            $output->writeln(sprintf(
                "%s the dashboard's client in tenant %s, authenticated by its key",
                $made ? 'Registered' : 'Updated',
                $tenant->slug->value ?? '',
            ), OutputInterface::OUTPUT_RAW);
        }
    }
}
