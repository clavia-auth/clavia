<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Primary\Cli;

use Clavia\Adapter\Primary\Cli\AuthorizeUrlCommand;
use Clavia\Adapter\Primary\Cli\SeedDevelopmentDataCommand;
use Clavia\Application\Clients\VettedClients;
use Clavia\Application\Development\BuildAuthorizationUrl;
use Clavia\Application\Development\SeedDashboardClient;
use Clavia\Application\Development\SeedDevelopmentData;
use Clavia\Application\Development\SeedManagementAccess;
use Clavia\Application\Management\Provisioning\AssignRole;
use Clavia\Application\Management\Provisioning\EnsureRole;
use Clavia\Application\Management\Provisioning\GrantClientAccess;
use Clavia\Application\Management\Provisioning\RegisterManagementApi;
use Clavia\Application\Port\OutgoingMail;
use Clavia\Application\Tenancy\RegisterDashboardClients;
use Clavia\Application\Tenancy\TenantSetUp;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\OAuth2\CodeChallenge;
use Clavia\Domain\OAuth2\CodeVerifier;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Shared\ScopeSet;
use Clavia\Domain\Shared\SecretGenerator;
use Clavia\Domain\Tenancy\TenantIdentity;
use ClaviaTest\Support\Clients;
use ClaviaTest\Support\Fake\FakePasswordHasher;
use ClaviaTest\Support\Fake\FixedHosts;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryAccessTokenRepository;
use ClaviaTest\Support\Fake\InMemoryClientGrantRepository;
use ClaviaTest\Support\Fake\InMemoryClientRegistrationRepository;
use ClaviaTest\Support\Fake\InMemoryClientRepository;
use ClaviaTest\Support\Fake\InMemoryDomainEvents;
use ClaviaTest\Support\Fake\InMemoryEncryptionKeys;
use ClaviaTest\Support\Fake\InMemoryResourceServerRepository;
use ClaviaTest\Support\Fake\InMemoryRoleRepository;
use ClaviaTest\Support\Fake\InMemorySigningKeys;
use ClaviaTest\Support\Fake\InMemoryTransactionManager;
use ClaviaTest\Support\Fake\InMemoryUserRepository;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\HeldScope;
use ClaviaTest\Support\TenantLifecycle;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

final class DevelopmentCommandsTest extends TestCase
{
    private InMemoryUserRepository $users;
    private InMemoryClientRepository $clients;
    private FakePasswordHasher $hasher;
    private InMemorySigningKeys $signingKeys;
    private TenantLifecycle $tenants;
    private HeldScope $held;

    #[\Override]
    protected function setUp(): void
    {
        $this->tenants = new TenantLifecycle();
        $this->held = HeldScope::enter($this->tenants->scope, TenantIdentity::system());
        $this->signingKeys = new InMemorySigningKeys(new FrozenClock());
        $this->users = new InMemoryUserRepository();
        $this->clients = new InMemoryClientRepository();
        $this->hasher = new FakePasswordHasher();
    }

    #[\Override]
    protected function tearDown(): void
    {
        $this->held->release();
    }

    // ── seed-dev ────────────────────────────────────────────────────────────────

    public function testSeedCreatesTheDefaultUserAndClientAndSaysHowToSignIn(): void
    {
        $tester = $this->seedCommand();

        self::assertSame(Command::SUCCESS, $tester->execute([]));

        $client = $this->clients->findByName(SeedDevelopmentData::CLIENT_NAME);
        $machine = $this->clients->findByName(SeedManagementAccess::CLIENT_NAME);
        $dashboard = $this->clients->findByName(SeedDashboardClient::CLIENT_NAME);
        self::assertNotNull($client);
        self::assertNotNull($machine);
        self::assertNotNull($dashboard);
        self::assertTrue($client->hasRedirectUri('http://localhost:3000/callback'));
        self::assertNotNull($this->users->findByEmail(ConnectionName::defaultPool(), 'dev@clavia.test'));
        $acme = $this->tenants->read->bySlug('acme');
        self::assertNotNull($acme);
        $bootstrap = $this->tenants->scope->within(
            $acme->tenant->identity(),
            fn (): ?Client => $this->tenants->clients->findByName(TenantSetUp::BOOTSTRAP_CLIENT_NAME),
        );
        self::assertNotNull($bootstrap);
        $display = $tester->getDisplay(true);
        self::assertSame(1, preg_match('/, secret (\S+) \(shown this once\)/', $display, $secret));
        self::assertSame(
            ['dev@clavia.test'],
            array_map(static fn (OutgoingMail $mail): string => $mail->to, $this->tenants->mailer->sent),
            "Invited as acme's administrator.",
        );
        self::assertSame(
            "Created user dev@clavia.test\n"
            . "Created public client {$client->id->value}\n"
            . "Created signing key {$this->signingKeys->activeKey()->kid}\n"
            . "Created the encryption keys request objects are encrypted to\n"
            . "Registered the Management API as https://management.clavia.test/api/v1/\n"
            . "Created machine client {$machine->id->value}, granted every management scope\n"
            . "Gave dev@clavia.test the 'Administrator' role\n"
            . "Created dashboard client clavia-dashboard\n"
            . "Created tenant acme at https://auth.acme.clavia.test; bootstrap client {$bootstrap->id->value}, "
            . "secret {$secret[1]} (shown this once)\n"
            . "dev@clavia.test is invited as its administrator: `clavia mail:outbox` has the link\n"
            . "No dashboard client in the other tenants: CLAVIA_DASHBOARD_JWKS_URI names no keys.\n"
            . "\n"
            . "The dashboard's .env.local (clavia-dashboard) for this deployment:\n"
            . "\n"
            . "  CLAVIA_ISSUER=https://auth.clavia.test\n"
            . "  CLAVIA_CLIENT_ID=clavia-dashboard\n"
            . "  CLAVIA_CLIENT_SECRET=dev-dashboard-secret-for-local-development-only\n"
            . "  CLAVIA_MANAGEMENT_API=https://management.clavia.test/api/v1/\n"
            . "  DASHBOARD_URL=https://management.clavia.test/dashboard\n"
            . "\n"
            . "Seeded. Sign in at https://auth.clavia.test/auth/login as dev@clavia.test / devpassword\n"
            . "Run `clavia authorize-url` to get a link that exercises the whole flow.\n"
            . "Call the Management API with a token from:\n"
            . "\n"
            . "  curl -s https://auth.clavia.test/oauth2/token \\\n"
            . "    -u '{$machine->id->value}:dev-m2m-secret-for-local-development-only' \\\n"
            . "    -d grant_type=client_credentials \\\n"
            . "    -d audience=https://management.clavia.test/api/v1/\n",
            $display,
        );
    }

    public function testSeedTakesItsValuesFromTheOptions(): void
    {
        $tester = $this->seedCommand();

        $exit = $tester->execute([
            '--email' => 'jane@example.com',
            '--password' => 'hunter2hunter2',
            '--redirect-uri' => 'https://app.example/cb',
        ]);

        $user = $this->users->findByEmail(ConnectionName::defaultPool(), 'jane@example.com');
        self::assertSame(Command::SUCCESS, $exit);
        self::assertTrue($this->hasher->verify('hunter2hunter2', (string) $user?->passwordHash()));
        self::assertTrue(
            $this->clients->findByName(SeedDevelopmentData::CLIENT_NAME)?->hasRedirectUri('https://app.example/cb'),
        );
    }

    public function testSeedingTwiceSaysThatBothAlreadyExist(): void
    {
        $this->seedCommand()->execute([]);
        $tester = $this->seedCommand();

        self::assertSame(Command::SUCCESS, $tester->execute([]));
        self::assertStringContainsString('User dev@clavia.test already exists', $tester->getDisplay(true));
        self::assertMatchesRegularExpression('/Client [A-Za-z0-9]{32} already exists/', $tester->getDisplay(true));
        self::assertMatchesRegularExpression(
            '/Signing key [A-Za-z0-9_-]{43} is already active/',
            $tester->getDisplay(true),
        );
    }

    public function testTheDashboardIsAConfidentialClientToldOfEverySignOut(): void
    {
        self::assertSame(Command::SUCCESS, $this->seedCommand()->execute([]));

        $dashboard = $this->clients->find(ClientId::fromString(SeedDashboardClient::CLIENT_ID));
        self::assertNotNull($dashboard);
        self::assertFalse($dashboard->isPublic());
        self::assertSame(ClientAuthMethod::ClientSecretBasic, $dashboard->authMethod);
        self::assertTrue($this->hasher->verify(SeedDashboardClient::CLIENT_SECRET, (string) $dashboard->secretHash()));
        self::assertTrue($dashboard->hasRedirectUri('https://management.clavia.test/dashboard/auth/callback'));
        self::assertTrue($dashboard->hasPostLogoutRedirectUri('https://management.clavia.test/dashboard/signed-out'));
        self::assertSame(
            'https://management.clavia.test/dashboard/auth/backchannel-logout',
            $dashboard->backChannelLogout?->uri->value,
        );
        self::assertTrue($dashboard->backChannelLogout?->sessionRequired);
        // #219: a sign-in that outlived its request starts again there.
        self::assertSame(
            'https://management.clavia.test/dashboard/auth/sign-in',
            $dashboard->initiateLoginUri?->uri->value,
        );

        // A rerun keeps it, and the connections an operator gave it.
        $this->clients->save($dashboard->withConnections([ConnectionName::defaultPool(), ConnectionName::email()]));
        $tester = $this->seedCommand();
        $tester->execute([]);
        self::assertStringContainsString('Kept dashboard client clavia-dashboard', $tester->getDisplay(true));
        $kept = $this->clients->find(ClientId::fromString(SeedDashboardClient::CLIENT_ID));
        self::assertCount(2, $kept->connections ?? []);
    }

    public function testThePublicDashboardClientOfAnEarlierSeedIsReplaced(): void
    {
        $earlier = Clients::public('rixaQ8uOc0yMJaziHkytaelGv1MZ3HkS');
        $this->clients->save($earlier->reconfigure(
            SeedDashboardClient::CLIENT_NAME,
            $earlier->redirectUris,
            $earlier->grantTypes,
            $earlier->responseTypes,
            $earlier->authMethod,
        ));

        self::assertSame(Command::SUCCESS, $this->seedCommand()->execute([]));

        self::assertNull($this->clients->find($earlier->id));
        self::assertSame(
            SeedDashboardClient::CLIENT_ID,
            $this->clients->findByName(SeedDashboardClient::CLIENT_NAME)?->id->value,
        );
    }

    public function testSeedRefusesOutsideDevelopmentAndCreatesNothing(): void
    {
        $tester = $this->seedCommand(isDevelopment: false);

        self::assertSame(Command::FAILURE, $tester->execute([]));
        self::assertStringContainsString('outside a development deployment', $tester->getDisplay(true));
        self::assertNull($this->users->findByEmail(ConnectionName::defaultPool(), 'dev@clavia.test'));
    }

    public function testSeedReportsAnInvalidOptionInsteadOfATrace(): void
    {
        $tester = $this->seedCommand();

        self::assertSame(Command::FAILURE, $tester->execute(['--redirect-uri' => 'not a url']));
        self::assertStringContainsString('A URL must', $tester->getDisplay(true));
    }

    // ── authorize-url ───────────────────────────────────────────────────────────

    public function testAuthorizeUrlPrintsALinkAndTheMatchingCurlCommand(): void
    {
        $this->seedCommand()->execute([]);
        $clientId = (string) $this->clients->findByName(SeedDevelopmentData::CLIENT_NAME)?->id->value;
        $tester = $this->authorizeUrlCommand();

        self::assertSame(Command::SUCCESS, $tester->execute([]));

        $display = $tester->getDisplay(true);
        self::assertSame(1, preg_match('#^   (https://auth\.clavia\.test/oauth2/authorize\?\S+)$#m', $display, $link));
        parse_str((string) parse_url($link[1], PHP_URL_QUERY), $query);
        self::assertSame('code', $query['response_type']);
        self::assertSame($clientId, $query['client_id']);
        self::assertSame('http://localhost:3000/callback', $query['redirect_uri']);
        self::assertSame('openid profile email', $query['scope']);
        self::assertSame('S256', $query['code_challenge_method']);

        // The verifier the curl command sends is the one the link's challenge was made from.
        self::assertSame(1, preg_match('/-d code_verifier=(\S+)/', $display, $verifier));
        self::assertSame(
            $query['code_challenge'],
            CodeChallenge::forVerifier(CodeVerifier::fromString($verifier[1]))->value,
        );
        self::assertStringContainsString("-d client_id={$clientId} ", $display);
        self::assertStringContainsString('-d redirect_uri=http://localhost:3000/callback ', $display);
        self::assertStringNotContainsString('NOTE', $display);
    }

    public function testAuthorizeUrlTakesItsValuesFromTheOptions(): void
    {
        $tester = $this->authorizeUrlCommand();

        $exit = $tester->execute([
            '--client-id' => 'mine',
            '--redirect-uri' => 'https://app.example/cb',
            '--scope' => 'openid',
        ]);

        self::assertSame(Command::SUCCESS, $exit);
        self::assertStringContainsString(
            'client_id=mine&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid&',
            $tester->getDisplay(true),
        );
    }

    public function testAuthorizeUrlWarnsWhenAutoLoginWouldSkipTheLoginPage(): void
    {
        $this->seedCommand()->execute([]);
        $tester = $this->authorizeUrlCommand('dev@clavia.test');

        self::assertSame(Command::SUCCESS, $tester->execute([]));
        self::assertStringContainsString(
            "NOTE: CLAVIA_DEV_AUTOLOGIN_EMAIL is set to 'dev@clavia.test'",
            $tester->getDisplay(true),
        );
    }

    public function testAuthorizeUrlSaysWhatToDoWhenThereIsNoClient(): void
    {
        $tester = $this->authorizeUrlCommand();

        self::assertSame(Command::FAILURE, $tester->execute([]));
        self::assertStringContainsString(
            'Run `clavia seed-dev` first, or pass --client-id.',
            $tester->getDisplay(true),
        );
    }

    public function testAuthorizeUrlReportsAnInvalidOptionInsteadOfATrace(): void
    {
        $tester = $this->authorizeUrlCommand();

        self::assertSame(Command::FAILURE, $tester->execute(['--client-id' => 'not an id']));
        self::assertStringContainsString('A client id is', $tester->getDisplay(true));
    }

    private function seedCommand(bool $isDevelopment = true): CommandTester
    {
        $random = new SeededRandomSource(1);

        return new CommandTester(new SeedDevelopmentDataCommand(
            new SeedDevelopmentData(
                $this->users,
                $this->clients,
                $this->hasher,
                new InMemoryTransactionManager(),
                $this->signingKeys,
                SigningAlgorithm::RS256,
                new InMemoryEncryptionKeys(new FrozenClock()),
                new SecretGenerator($random),
                $random,
                new FrozenClock(),
                $isDevelopment,
            ),
            $this->seedManagementAccess($random, $isDevelopment),
            new SeedDashboardClient($this->clients, $this->hasher, new FrozenClock(), $isDevelopment),
            $this->tenants->seedTenant($isDevelopment),
            new RegisterDashboardClients($this->tenants->tenants, $this->tenants->scope, $this->tenants->dashboard),
            'clavia.test',
            FixedHosts::system(),
        ));
    }

    private function seedManagementAccess(SeededRandomSource $random, bool $isDevelopment): SeedManagementAccess
    {
        $grants = new InMemoryClientGrantRepository();
        $apis = new InMemoryResourceServerRepository($grants);
        $clock = new FrozenClock();
        $secrets = new SecretGenerator($random);
        $roles = new InMemoryRoleRepository($apis, $this->users);

        return new SeedManagementAccess(
            $this->clients,
            $apis,
            new RegisterManagementApi(
                $apis,
                new InMemoryTransactionManager(),
                $secrets,
                $clock,
                FixedHosts::system(),
                new InMemoryDomainEvents(),
            ),
            null,
            $this->hasher,
            $clock,
            new GrantClientAccess(
                $this->clients,
                $apis,
                $grants,
                $clock,
                new InMemoryDomainEvents(),
                new InMemoryAccessTokenRepository(),
                new VettedClients(new InMemoryClientRegistrationRepository()),
                new InMemoryTransactionManager(),
            ),
            new EnsureRole(
                $roles,
                $apis,
                new InMemoryTransactionManager(),
                $secrets,
                $clock,
                new InMemoryDomainEvents(),
            ),
            new AssignRole($roles, $this->users, $clock, new InMemoryDomainEvents(), new InMemoryTransactionManager()),
            new InMemoryTransactionManager(),
            $isDevelopment,
        );
    }

    private function authorizeUrlCommand(?string $devAutologinEmail = null): CommandTester
    {
        $random = new SeededRandomSource(2);

        return new CommandTester(new AuthorizeUrlCommand(
            new BuildAuthorizationUrl(
                $this->clients,
                new SecretGenerator($random),
                $random,
                ScopeSet::fromString('openid profile email'),
            ),
            FixedHosts::system(),
            $devAutologinEmail,
        ));
    }
}
