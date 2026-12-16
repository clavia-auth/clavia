<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Adapter\Primary\Cli\TenantConsole;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PhpDbTenantRepository;
use Clavia\Application\Management\Users\Jobs\QueueUserExport;
use Clavia\Application\Oidc\Keys\GenerateSigningKey;
use Clavia\Application\Port\DeviceAuthorizationStore;
use Clavia\Application\Port\LoginStateStore;
use Clavia\Application\Port\MailOutbox;
use Clavia\Application\Port\SessionStore;
use Clavia\Application\Port\TokenSigner;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Audit\AuditLog;
use Clavia\Domain\Audit\AuditQuery;
use Clavia\Domain\Authentication\AuthenticationMethod;
use Clavia\Domain\Authentication\LoginState;
use Clavia\Domain\Authentication\Session;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\ClientType;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Identity\Jobs\UserJob;
use Clavia\Domain\Identity\Jobs\UserJobRepository;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Rbac\Role;
use Clavia\Domain\Rbac\RoleRepository;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\PageRequest;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantRepository;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\TestStorage;
use DateTimeImmutable;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Symfony\Component\Console\Application as ConsoleApplication;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Tester\ApplicationTester;

/**
 * Every request and every command runs in one tenant's scope (docs/design/multi-tenancy.md §5.1,
 * §5.2): the tenant its host or `--tenant` names, and a host no tenant has is `404`.
 */
final class TenantsTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

    public function testAHostNoTenantHasIsABare404BeforeRouting(): void
    {
        foreach (['auth.attacker.example', 'auth.globex.clavia.test', 'api.clavia.test', 'clavia.test'] as $host) {
            foreach (['/healthz', '/.well-known/openid-configuration', '/no-such-route'] as $path) {
                $response = $this->request(
                    RequestMethodInterface::METHOD_GET,
                    $path,
                    ['Accept' => 'text/html'],
                    $host,
                );

                self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $response->getStatusCode(), $host . $path);
                self::assertSame('', (string) $response->getBody(), 'Nothing describes why.');
                self::assertSame('', $response->getHeaderLine('Content-Type'));
                self::assertSame([], $response->getHeader('Set-Cookie'));
            }
        }
    }

    public function testTheInstancesHostsServeAsTheyDidAndAPortChangesNothing(): void
    {
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->get('/.well-known/openid-configuration')->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->request(RequestMethodInterface::METHOD_GET, '/healthz', [], self::MANAGEMENT_HOST)->getStatusCode(),
        );
        $withAPort = $this->request(RequestMethodInterface::METHOD_GET, '/healthz', [], self::AUTH_HOST . ':8443');
        self::assertSame(StatusCodeInterface::STATUS_OK, $withAPort->getStatusCode());
    }

    public function testATenantsHostsAreServed(): void
    {
        $this->aTenant('acme');

        foreach (['auth.acme.clavia.test', 'management.acme.clavia.test'] as $host) {
            self::assertSame(
                StatusCodeInterface::STATUS_OK,
                $this->request(RequestMethodInterface::METHOD_GET, '/healthz', [], $host)->getStatusCode(),
                $host,
            );
        }
    }

    /** §6.2, slice 2: a tenant is its own OpenID provider, its issuer derived from its slug. */
    public function testATenantGetsItsOwnDiscoveryAndIssuer(): void
    {
        $this->aTenant('acme');

        foreach (['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server'] as $path) {
            $acme = $this->request(RequestMethodInterface::METHOD_GET, $path, [], 'auth.acme.clavia.test');
            self::assertSame(StatusCodeInterface::STATUS_OK, $acme->getStatusCode(), $path);
            $document = self::json($acme);
            self::assertSame('https://auth.acme.clavia.test', $document['issuer'], $path);
            foreach (array_keys($document) as $member) {
                if ($member !== 'issuer' && is_string($document[$member]) && str_contains($document[$member], '://')) {
                    $url = $document[$member];
                    self::assertStringStartsWith('https://auth.acme.clavia.test/', $url, (string) $member);
                }
            }

            self::assertSame('https://auth.clavia.test', self::json($this->get($path))['issuer'], 'Unchanged.');
        }
    }

    /** §2, §9 slice 7: each tenant signs with keys of its own, and publishes those alone. */
    public function testEachTenantPublishesItsOwnKeys(): void
    {
        $acme = $this->aTenant('acme')->identity();
        /** @var TenantScope $scope */
        $scope = $this->container()->get(TenantScope::class);
        /** @var GenerateSigningKey $generate */
        $generate = $this->container()->get(GenerateSigningKey::class);
        $scope->within($acme, static fn (): mixed => $generate());

        $kids = fn (string $host): array => array_column(
            (array) self::json($this->get('/oidc/jwks.json', host: $host))['keys'],
            'kid',
        );
        $system = $kids(self::AUTH_HOST);
        $acmes = $kids('auth.acme.clavia.test');

        self::assertNotSame([], $acmes);
        self::assertSame([], array_values(array_intersect($system, $acmes)), 'No key is both tenants\'.');
        // What signs the system tenant's ID tokens is not among the keys acme's relying parties verify with.
        /** @var TokenSigner $signer */
        $signer = $this->container()->get(TokenSigner::class);
        self::assertNotContains($this->inSystemTenant($signer->activeKey(...))->kid, $acmes);
    }

    /**
     * §2, *Redis*; §9 slice 9: a session id, a sign-in handle and a device code are their tenant's alone,
     * however a browser or a device presents them to another tenant.
     */
    public function testASessionAHandleAndADeviceCodeMeanNothingToAnotherTenant(): void
    {
        $acme = $this->aTenant('acme')->identity();
        /** @var TenantScope $scope */
        $scope = $this->container()->get(TenantScope::class);
        /** @var SessionStore $sessions */
        $sessions = $this->container()->get(SessionStore::class);
        /** @var LoginStateStore $loginStates */
        $loginStates = $this->container()->get(LoginStateStore::class);
        /** @var DeviceAuthorizationStore $devices */
        $devices = $this->container()->get(DeviceAuthorizationStore::class);

        $this->container()->get(ClientRepository::class)->save(Client::register(
            ClientId::fromString('tv-app'),
            'Living room TV',
            ClientType::Public,
            ClientAuthMethod::None,
            null,
            [],
            [GrantType::DeviceCode],
            [],
            new DateTimeImmutable(),
        ));
        $started = self::json($this->post('/oauth2/device/code', ['client_id' => 'tv-app', 'scope' => 'openid']));
        self::assertIsString($started['device_code']);
        $deviceCode = Digest::of($started['device_code']);
        $this->inSystemTenant(function () use ($sessions, $loginStates): void {
            $sessions->save('a-session-id', Session::establish(
                UserId::fromString('6a7f3c1e-2b4d-4e5f-8a9b-0c1d2e3f4a5b'),
                [AuthenticationMethod::Password],
                ConnectionName::defaultPool(),
                'a-sid',
                new DateTimeImmutable(),
                3600,
            ), 3600);
            $loginStates->put('a-handle', new LoginState('/oauth2/authorize?x'));
        });

        $found = static fn (): array => [
            $sessions->find('a-session-id') !== null,
            $loginStates->get('a-handle') !== null,
            $devices->findByDeviceCode($deviceCode) !== null,
        ];
        self::assertSame([true, true, true], $this->inSystemTenant($found));
        self::assertSame([false, false, false], $scope->within($acme, $found));
    }

    /** §5.1 step 4: PHP keeps the machine planes off the sign-in origin, whatever Caddy routes. */
    public function testTheMachinePlanesAnswerOnTheManagementHostAlone(): void
    {
        $this->boot(['CLAVIA_FGA_URL' => 'http://openfga.invalid:8080', 'CLAVIA_FGA_API_KEY' => str_repeat('k', 16)]);
        $this->aTenant('acme');
        $planes = [
            [RequestMethodInterface::METHOD_GET, '/api/v1/users'],
            [RequestMethodInterface::METHOD_GET, '/scim/v2/Users'],
            [RequestMethodInterface::METHOD_POST, '/access/v1/evaluation'],
        ];

        foreach (['auth.clavia.test', 'auth.acme.clavia.test'] as $host) {
            foreach ($planes as [$method, $path]) {
                $response = $this->request($method, $path, ['Authorization' => 'Bearer x'], $host);

                self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $response->getStatusCode(), $host . $path);
                self::assertSame('', (string) $response->getBody(), 'A bare 404, as Caddy answers.');
                self::assertSame('', $response->getHeaderLine('WWW-Authenticate'), 'Nothing was asked of the token.');
            }
        }
        foreach ($planes as [$method, $path]) {
            $response = $this->request($method, $path, [], self::MANAGEMENT_HOST);
            self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $response->getStatusCode(), $path);
        }
    }

    /** §7 rule 6: a tenant's Management API is its own audience, so another tenant's token is refused. */
    public function testATenantsManagementApiNamesItselfAndRefusesTheSystemTenantsToken(): void
    {
        $this->aTenant('acme');
        $systemToken = $this->adminToken();

        $challenge = $this->request(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/users',
            [],
            'management.acme.clavia.test',
        );
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $challenge->getStatusCode());
        self::assertSame(
            'Bearer realm="https://management.acme.clavia.test/api/v1/"',
            $challenge->getHeaderLine('WWW-Authenticate'),
        );

        $refused = $this->request(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/users',
            ['Authorization' => 'Bearer ' . $systemToken],
            'management.acme.clavia.test',
        );
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $refused->getStatusCode());
        self::assertStringContainsString('error="invalid_token"', $refused->getHeaderLine('WWW-Authenticate'));

        $own = $this->request(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/users',
            ['Authorization' => 'Bearer ' . $systemToken],
            self::MANAGEMENT_HOST,
        );
        self::assertSame(StatusCodeInterface::STATUS_OK, $own->getStatusCode(), 'On its own tenant it is good.');
    }

    /**
     * §2, *Tenants share a site*; §7 rule 8: the POSTs without a CSRF token take a form of this origin
     * only. Another tenant's page is same-site, so its `Lax` cookies would ride along.
     */
    public function testTheFormsWithoutACsrfTokenRefuseAnotherOrigin(): void
    {
        $this->aTenant('acme');
        $refusals = [
            'another tenant, by Fetch Metadata' => ['Sec-Fetch-Site' => 'same-site'],
            'another site, by Fetch Metadata' => ['Sec-Fetch-Site' => 'cross-site'],
            'another tenant, by Origin' => ['Sec-Fetch-Site' => '', 'Origin' => 'https://auth.acme.clavia.test'],
            'an opaque origin' => ['Sec-Fetch-Site' => '', 'Origin' => 'null'],
            'no word of where it came from' => ['Sec-Fetch-Site' => ''],
        ];

        foreach (['/auth/logout', '/auth/theme', '/auth/language'] as $path) {
            foreach ($refusals as $case => $headers) {
                $response = $this->post($path, ['theme' => 'dark', 'language' => 'fr'], headers: $headers);

                $at = $path . ': ' . $case;
                self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $response->getStatusCode(), $at);
                self::assertSame([], $response->getHeader('Set-Cookie'), $path . ': nothing changed.');
            }

            $ours = $this->post(
                $path,
                ['theme' => 'dark', 'language' => 'fr'],
                headers: ['Sec-Fetch-Site' => '', 'Origin' => 'https://auth.clavia.test'],
            );
            $at = $path . ': its own origin.';
            self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $ours->getStatusCode(), $at);
            $sameOrigin = $this->post($path, ['theme' => 'dark', 'language' => 'fr']);
            self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $sameOrigin->getStatusCode(), $path);
        }
    }

    /**
     * §6.4, slice 12: Caddy asks before a certificate on demand; a host some tenant has is 200, anything else 404,
     * and the question is answered on the internal listener alone.
     */
    public function testCaddyIsToldWhichHostsATenantHas(): void
    {
        $this->aTenant('acme');
        $ask = fn (string $query): int => $this->request(
            RequestMethodInterface::METHOD_GET,
            '/tls/ask?' . $query,
            [],
            'localhost:8081',
            serverParams: ['CLAVIA_LISTENER' => 'internal'],
        )->getStatusCode();

        foreach (
            [
                'auth.acme.clavia.test',
                'management.acme.clavia.test',
                'AUTH.ACME.CLAVIA.TEST',
                'auth.clavia.test',
                'management.clavia.test',
            ] as $known
        ) {
            self::assertSame(StatusCodeInterface::STATUS_OK, $ask('domain=' . rawurlencode($known)), $known);
        }
        foreach (
            [
                'auth.globex.clavia.test',
                'www.acme.clavia.test',
                'auth.acme.clavia.test.',
                'x.auth.acme.clavia.test',
                'auth.acme.attacker.example',
                'clavia.test',
                str_repeat('a', 250) . '.clavia.test',
                '',
            ] as $unknown
        ) {
            self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $ask('domain=' . rawurlencode($unknown)), $unknown);
        }
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $ask(''), 'No domain.');
        self::assertSame(
            StatusCodeInterface::STATUS_NOT_FOUND,
            $ask('domain=auth.acme.clavia.test&domain=auth.acme.clavia.test'),
            'Named twice.',
        );

        foreach ([self::AUTH_HOST, self::MANAGEMENT_HOST, 'auth.acme.clavia.test'] as $public) {
            $response = $this->request(
                RequestMethodInterface::METHOD_GET,
                '/tls/ask?domain=auth.acme.clavia.test',
                ['CLAVIA_LISTENER' => 'internal'],
                $public,
            );
            self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $response->getStatusCode(), $public);
        }
    }

    public function testTheInternalListenerServesTheInstanceWhateverHostAProbeUses(): void
    {
        $response = $this->request(
            RequestMethodInterface::METHOD_GET,
            '/healthz',
            [],
            '10.0.0.5',
            serverParams: ['CLAVIA_LISTENER' => 'internal'],
        );

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode());
    }

    public function testACommandRunsInTheSystemTenantOrTheOneItsOptionNames(): void
    {
        $acme = $this->aTenant('acme');
        $console = $this->console();

        self::assertSame(0, $console->run(['command' => 'probe:tenant']));
        self::assertSame('system', trim($console->getDisplay()));

        self::assertSame(0, $console->run(['command' => 'probe:tenant', '--tenant' => 'acme']));
        self::assertSame($acme->id->value, trim($console->getDisplay()));

        $unknown = ['command' => 'probe:tenant', '--tenant' => 'globex'];
        self::assertSame(64, $console->run($unknown, ['capture_stderr_separately' => true]));
        self::assertStringContainsString('No tenant has that slug.', $console->getErrorOutput());
        self::assertSame('', $console->getDisplay(), 'The command did not run.');
    }

    /** §5.3, §6.1, slice 10: the system tenant's operator makes, reads, renames and deletes a tenant. */
    public function testATenantIsCreatedReadRenamedAndDeleted(): void
    {
        $this->adminToken();

        $created = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/tenants', [
            'slug' => 'globex',
            'name' => 'Globex',
        ]);
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $created->getStatusCode(), (string) $created->getBody());
        $tenant = self::json($created);
        self::assertIsString($tenant['id']);
        self::assertSame('/api/v1/tenants/' . $tenant['id'], $created->getHeaderLine('Location'));
        self::assertSame('globex', $tenant['slug']);
        self::assertFalse($tenant['system']);
        self::assertSame('https://auth.globex.clavia.test', $tenant['issuer']);
        self::assertSame(
            ['auth' => 'auth.globex.clavia.test', 'management' => 'management.globex.clavia.test'],
            $tenant['hosts'],
        );
        self::assertNull($tenant['invitation'], 'Nobody was asked for.');
        $path = '/api/v1/tenants/' . $tenant['id'];

        $read = self::json($this->api(RequestMethodInterface::METHOD_GET, $path));
        self::assertSame('Globex', $read['name']);
        self::assertArrayNotHasKey('bootstrap_client', $read, 'Its secret was shown once.');
        $listed = self::json($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/tenants'));
        self::assertSame(2, $listed['total'], 'The system tenant is listed too.');
        self::assertSame(
            1,
            self::json(
                $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/tenants', query: ['q' => 'glob']),
            )['total'],
        );

        $renamed = $this->api(RequestMethodInterface::METHOD_PATCH, $path, ['name' => 'Globex Corporation']);
        self::assertSame(StatusCodeInterface::STATUS_OK, $renamed->getStatusCode());
        self::assertSame('Globex Corporation', self::json($renamed)['name']);
        self::assertSame('globex', self::json($renamed)['slug'], 'A slug never changes.');

        $unconfirmed = $this->api(RequestMethodInterface::METHOD_DELETE, $path);
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $unconfirmed->getStatusCode());
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->globexHealth(),
        );

        $deleted = $this->api(RequestMethodInterface::METHOD_DELETE, $path, query: ['confirm' => 'delete']);
        self::assertSame(StatusCodeInterface::STATUS_NO_CONTENT, $deleted->getStatusCode());
        self::assertSame(
            StatusCodeInterface::STATUS_NOT_FOUND,
            $this->api(RequestMethodInterface::METHOD_GET, $path)->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_NOT_FOUND,
            $this->globexHealth(),
            'Its hosts name no tenant any more.',
        );

        $audit = $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/audit-events', query: [
            'target_type' => 'tenant',
            'target_id' => $tenant['id'],
        ]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $audit->getStatusCode(), (string) $audit->getBody());
        /** @var array{items: list<array{type: string}>} $events */
        $events = self::json($audit);
        $trail = array_map(static fn (array $event): string => $event['type'], $events['items']);
        self::assertSame(['tenant.deleted', 'tenant.updated', 'tenant.created'], $trail);
    }

    /** §5.3 steps 1, 2: the system tenant is never deleted; a slug is checked, and taken once. */
    public function testTheSystemTenantStaysAndASlugIsRefusedAtTheMember(): void
    {
        $this->adminToken();

        $system = $this->api(
            RequestMethodInterface::METHOD_DELETE,
            '/api/v1/tenants/' . TenantId::system()->value,
            query: ['confirm' => 'delete'],
        );
        self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $system->getStatusCode());

        foreach (['auth', 'xn--acme', 'Acme', 'ab'] as $slug) {
            $refused = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/tenants', [
                'slug' => $slug,
                'name' => 'Refused',
            ]);
            self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $refused->getStatusCode(), $slug);
            /** @var array{errors: list<array{pointer: string}>} $problem */
            $problem = self::document($refused);
            self::assertSame('/slug', $problem['errors'][0]['pointer'], $slug);
        }

        $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/tenants', ['slug' => 'globex', 'name' => 'Globex']);
        $taken = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/tenants', [
            'slug' => 'globex',
            'name' => 'Another',
        ]);
        self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $taken->getStatusCode());
        self::assertSame(2, self::json($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/tenants'))['total']);
    }

    /**
     * §5.3 step 3, §7 rule 2: the bootstrap client's token reaches its tenant's Management API, and nothing of
     * the system tenant's; the tenants' scopes exist on the system tenant's API alone.
     */
    public function testTheBootstrapClientReachesItsTenantAndNothingElse(): void
    {
        $this->adminToken();
        $created = self::json($this->api(RequestMethodInterface::METHOD_POST, '/api/v1/tenants', [
            'slug' => 'globex',
            'name' => 'Globex',
        ]));
        $bootstrap = $created['bootstrap_client'];
        self::assertIsArray($bootstrap);
        self::assertIsString($bootstrap['client_id']);
        self::assertIsString($bootstrap['client_secret']);
        $credentials = [$bootstrap['client_id'], $bootstrap['client_secret']];
        $globexApi = 'https://management.globex.clavia.test/api/v1/';

        $issued = $this->post(
            '/oauth2/token',
            ['grant_type' => 'client_credentials', 'audience' => $globexApi],
            $credentials,
            host: 'auth.globex.clavia.test',
        );
        self::assertSame(StatusCodeInterface::STATUS_OK, $issued->getStatusCode(), (string) $issued->getBody());
        $token = self::json($issued)['access_token'];
        self::assertIsString($token);
        $scopes = explode(' ', (string) self::json($issued)['scope']);
        self::assertContains('read:users', $scopes);
        self::assertNotContains('read:tenants', $scopes, 'No other tenant defines the tenants\' scopes.');

        $own = $this->request(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/users',
            ['Authorization' => 'Bearer ' . $token],
            'management.globex.clavia.test',
        );
        self::assertSame(StatusCodeInterface::STATUS_OK, $own->getStatusCode(), (string) $own->getBody());
        self::assertSame(0, self::json($own)['total'], 'None of the system tenant\'s accounts.');

        $theSystemTenants = $this->request(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/users',
            ['Authorization' => 'Bearer ' . $token],
            self::MANAGEMENT_HOST,
        );
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $theSystemTenants->getStatusCode());

        $elsewhere = $this->post(
            '/oauth2/token',
            ['grant_type' => 'client_credentials', 'audience' => self::MANAGEMENT_API],
            $credentials,
        );
        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $elsewhere->getStatusCode(), 'An unknown client.');

        $widened = $this->post(
            '/oauth2/token',
            ['grant_type' => 'client_credentials', 'audience' => $globexApi, 'scope' => 'read:tenants'],
            $credentials,
            host: 'auth.globex.clavia.test',
        );
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $widened->getStatusCode());
        self::assertSame('invalid_scope', self::json($widened)['error']);

        foreach (['/api/v1/tenants', '/api/v1/tenants/' . TenantId::system()->value] as $path) {
            $absent = $this->request(
                RequestMethodInterface::METHOD_GET,
                $path,
                ['Authorization' => 'Bearer ' . $token],
                'management.globex.clavia.test',
            );
            self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $absent->getStatusCode(), $path);
        }
    }

    /** §5.3 steps 3, 4: an administrator is made in the new tenant and invited from it, after the commit. */
    public function testTheAdministratorIsInvitedFromTheNewTenant(): void
    {
        $this->adminToken();

        $created = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/tenants', [
            'slug' => 'globex',
            'name' => 'Globex',
            'administrator' => ['email' => 'grace@globex.example'],
        ]);
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $created->getStatusCode(), (string) $created->getBody());
        self::assertSame('sent', self::json($created)['invitation']);

        /** @var MailOutbox $outbox */
        $outbox = $this->container()->get(MailOutbox::class);
        $mail = $outbox->recent(1)[0] ?? null;
        self::assertNotNull($mail);
        self::assertSame('grace@globex.example', $mail->to);
        self::assertStringContainsString('https://auth.globex.clavia.test/auth/', $mail->text);

        $tenant = $this->container()->get(TenantRepository::class)->bySlug(TenantSlug::fromString('globex'));
        self::assertNotNull($tenant);
        /** @var TenantScope $scope */
        $scope = $this->container()->get(TenantScope::class);
        $scope->within($tenant->identity(), function (): void {
            $roles = $this->container()->get(RoleRepository::class);
            $administrator = $this->container()->get(UserRepository::class)
                ->findByEmail(ConnectionName::defaultPool(), 'grace@globex.example');
            self::assertNotNull($administrator);
            self::assertSame(
                ['Administrator'],
                array_map(static fn (Role $role): string => $role->name, $roles->rolesOf($administrator->id)),
            );
        });

        self::assertSame(
            0,
            self::json($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/users'))['total'],
            'The system tenant has no such account.',
        );
    }

    /**
     * §5.2, slice 11: without `--tenant` a worker serves every tenant in one run, each in its scope; with it, the
     * one it names alone.
     */
    public function testTheWorkersServeEveryTenantInOneRunOrTheOneNamed(): void
    {
        $clock = $this->freezeClock();
        $this->adminToken();
        $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/tenants', ['slug' => 'globex', 'name' => 'Globex']);
        $globex = $this->container()->get(TenantRepository::class)->bySlug(TenantSlug::fromString('globex'));
        self::assertNotNull($globex);
        $globex = $globex->identity();
        /** @var TenantScope $scope */
        $scope = $this->container()->get(TenantScope::class);
        /** @var QueueUserExport $queue */
        $queue = $this->container()->get(QueueUserExport::class);
        $jobs = $this->container()->get(UserJobRepository::class);
        $console = $this->console();

        $ours = $queue(null);
        $theirs = $scope->within($globex, static fn (): UserJob => $queue(null));
        self::assertSame(0, $console->run(['command' => 'jobs:run']), $console->getDisplay());
        self::assertStringContainsString('Ran 2 jobs;', $console->getDisplay());
        self::assertTrue($jobs->find($ours->id)?->isFinished());
        self::assertTrue($scope->within($globex, static fn (): ?bool => $jobs->find($theirs->id)?->isFinished()));

        $ours = $queue(null);
        $theirs = $scope->within($globex, static fn (): UserJob => $queue(null));
        self::assertSame(0, $console->run(['command' => 'jobs:run', '--tenant' => 'globex']));
        self::assertStringContainsString('Ran 1 job;', $console->getDisplay());
        self::assertFalse($jobs->find($ours->id)?->isFinished(), 'Not the tenant it was asked to serve.');
        self::assertTrue($scope->within($globex, static fn (): ?bool => $jobs->find($theirs->id)?->isFinished()));

        $log = $this->container()->get(AuditLog::class);
        $events = static fn (): int => $log->page(new AuditQuery(), PageRequest::of(1, 1))->total;
        self::assertGreaterThan(0, $events());
        self::assertGreaterThan(0, $scope->within($globex, $events));
        $clock->advance(91 * 86_400);
        self::assertSame(0, $console->run(['command' => 'audit:purge']));
        self::assertSame(0, $events(), 'Past retention in the system tenant');
        self::assertSame(0, $scope->within($globex, $events), 'and in the other.');

        foreach (['webhooks:deliver', 'fga:sync', 'clients:purge-unused'] as $worker) {
            self::assertSame(0, $console->run(['command' => $worker]), $worker . ': ' . $console->getDisplay());
        }
    }

    private function globexHealth(): int
    {
        return $this->request(RequestMethodInterface::METHOD_GET, '/healthz', [], 'auth.globex.clavia.test')
            ->getStatusCode();
    }

    private function aTenant(string $slug): Tenant
    {
        $tenant = Tenant::create(
            TenantSlug::fromString($slug),
            TenantName::fromString(ucfirst($slug)),
            new FrozenClock(),
            new SeededRandomSource(479),
        );
        new PhpDbTenantRepository(TestStorage::database())->add($tenant);

        return $tenant;
    }

    /** The console, with one more command that prints the tenant it runs in. */
    private function console(): ApplicationTester
    {
        /** @var ConsoleApplication $console */
        $console = $this->container()->get(ConsoleApplication::class);
        self::assertInstanceOf(TenantConsole::class, $console);
        /** @var TenantScope $scope */
        $scope = $this->container()->get(TenantScope::class);
        $console->setAutoExit(false);
        $console->addCommand(new class ($scope) extends Command {
            public function __construct(private readonly TenantScope $scope)
            {
                parent::__construct('probe:tenant');
            }

            #[\Override]
            protected function execute(InputInterface $input, OutputInterface $output): int
            {
                $tenant = $this->scope->current();
                $output->writeln($tenant->isSystem() ? 'system' : $tenant->id->value);

                return Command::SUCCESS;
            }
        });

        return new ApplicationTester($console);
    }
}
