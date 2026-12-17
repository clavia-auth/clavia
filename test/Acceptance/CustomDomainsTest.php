<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Application\Port\DnsTxtRecords;
use Clavia\Domain\Audit\AuditEvent;
use Clavia\Domain\Audit\AuditEventType;
use Clavia\Domain\Audit\AuditLog;
use Clavia\Domain\Audit\AuditQuery;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\Shared\Page;
use Clavia\Domain\Shared\PageRequest;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FakeDnsTxtRecords;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\OidcFixtures;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;
use Symfony\Component\Console\Application as ConsoleApplication;
use Symfony\Component\Console\Tester\ApplicationTester;

/**
 * docs/design/multi-tenancy-organisations.md §5.4, §7 rule 5, and §10 question 1 as settled on #518: a tenant's
 * sign-in pages on a domain of its own once a `TXT` record proves it, until the record lapses; each host an
 * issuer of its own, what one issues used there alone.
 */
final class CustomDomainsTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use OidcFixtures;
    use MachineFixtures;
    use ManagementFixtures;

    private const string DOMAIN = 'login.acme.example';

    private FakeDnsTxtRecords $dns;

    private FrozenClock $clock;

    public function testADomainServesOnceProvenAndStopsWhenItsRecordLapses(): void
    {
        $this->bootWithCustomDomains();
        $this->managementToken = $this->adminToken();

        $added = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/custom-domains', [
            'domain' => 'Login.ACME.example',
        ]);
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $added->getStatusCode(), (string) $added->getBody());
        $domain = self::json($added);
        self::assertSame(self::DOMAIN, $domain['domain']);
        self::assertSame('pending', $domain['status']);
        self::assertSame('https://' . self::DOMAIN, $domain['issuer']);
        self::assertSame('edge.clavia.example', $domain['cname_target']);
        self::assertIsArray($domain['verification']);
        self::assertSame('_clavia-challenge.' . self::DOMAIN, $domain['verification']['name']);
        self::assertIsString($domain['verification']['value']);
        self::assertIsString($domain['id']);
        $id = $domain['id'];
        self::assertSame('/api/v1/custom-domains/' . $id, $added->getHeaderLine('Location'));

        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $this->discovery()->getStatusCode(), 'Pending.');
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $this->askForACertificate());

        $this->clock->advance(60);
        $unproven = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/custom-domains/' . $id . '/verify');
        self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $unproven->getStatusCode());
        $this->dns->publish('_clavia-challenge.' . self::DOMAIN, 'v=spf1 -all');
        $this->dns->publish('_clavia-challenge.' . self::DOMAIN, $domain['verification']['value']);
        $verified = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/custom-domains/' . $id . '/verify');
        self::assertSame(StatusCodeInterface::STATUS_OK, $verified->getStatusCode(), (string) $verified->getBody());
        self::assertSame('verified', self::json($verified)['status']);

        $discovery = $this->discovery();
        self::assertSame(StatusCodeInterface::STATUS_OK, $discovery->getStatusCode());
        $document = self::json($discovery);
        self::assertSame('https://' . self::DOMAIN, $document['issuer']);
        self::assertSame('https://' . self::DOMAIN . '/oauth2/token', $document['token_endpoint']);
        self::assertSame(
            'https://auth.clavia.test',
            self::json($this->get('/.well-known/openid-configuration'))['issuer'],
            'The tenant\'s own host keeps serving, as an issuer of its own.',
        );
        self::assertSame(StatusCodeInterface::STATUS_OK, $this->askForACertificate());
        $listed = self::json($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/custom-domains'));
        self::assertSame([self::DOMAIN], array_column($listed, 'domain'));

        // The record goes: the domain keeps serving while it fails, and is switched off after seven days.
        $this->dns->withdraw('_clavia-challenge.' . self::DOMAIN);
        self::assertStringContainsString('1 missing its record, 0 switched off', $this->checkDomains());
        $this->clock->advance(6 * 86400);
        $this->checkDomains();
        self::assertSame(StatusCodeInterface::STATUS_OK, $this->discovery()->getStatusCode(), 'Failing, still served.');
        $this->adminToken();
        $failing = self::json($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/custom-domains/' . $id));
        self::assertSame('verified', $failing['status']);
        self::assertNotNull($failing['failing_since']);

        $this->clock->advance(86400);
        self::assertStringContainsString('1 switched off', $this->checkDomains());
        $this->adminToken();
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $this->discovery()->getStatusCode(), 'Lapsed.');
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $this->askForACertificate());
        $lapsed = self::json($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/custom-domains/' . $id));
        self::assertSame('lapsed', $lapsed['status']);
        self::assertSame(
            [
                AuditEventType::CustomDomainLapsed->value,
                AuditEventType::CustomDomainVerified->value,
                AuditEventType::CustomDomainCreated->value,
            ],
            $this->domainEvents(),
        );

        // Proven again, it serves again; deleted, it serves nothing.
        $this->clock->advance(60);
        $this->dns->publish('_clavia-challenge.' . self::DOMAIN, $domain['verification']['value']);
        $again = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/custom-domains/' . $id . '/verify');
        self::assertSame('verified', self::json($again)['status']);
        self::assertSame(StatusCodeInterface::STATUS_OK, $this->discovery()->getStatusCode());
        $this->clock->advance(60);
        $deleted = $this->api(RequestMethodInterface::METHOD_DELETE, '/api/v1/custom-domains/' . $id);
        self::assertSame(StatusCodeInterface::STATUS_NO_CONTENT, $deleted->getStatusCode());
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $this->discovery()->getStatusCode());
        self::assertSame(
            [AuditEventType::CustomDomainDeleted->value, AuditEventType::CustomDomainVerified->value],
            array_slice($this->domainEvents(), 0, 2),
        );
    }

    public function testAnOperatorAddsNoDomainOfThisServersOwnNorOneServingAnotherTenant(): void
    {
        $this->bootWithCustomDomains();
        $this->managementToken = $this->adminToken();
        $add = fn (string $domain): int => $this->api(
            RequestMethodInterface::METHOD_POST,
            '/api/v1/custom-domains',
            ['domain' => $domain],
        )->getStatusCode();

        foreach (['clavia.test', 'auth.globex.clavia.test', 'login.CLAVIA.test'] as $own) {
            self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $add($own), $own);
        }
        foreach (['localhost', '203.0.113.7', 'login.acme.example.', '-x.example'] as $noHost) {
            self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $add($noHost), $noHost);
        }
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $add(self::DOMAIN));
        self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $add(self::DOMAIN), 'The tenant has it.');
    }

    public function testWithCustomDomainsOffNothingIsAddedAndNothingServed(): void
    {
        $this->boot();
        $this->managementToken = $this->adminToken();

        $refused = $this->api(
            RequestMethodInterface::METHOD_POST,
            '/api/v1/custom-domains',
            ['domain' => self::DOMAIN],
        );
        self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $refused->getStatusCode());
        self::assertSame([], self::json($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/custom-domains')));
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $this->discovery()->getStatusCode());
    }

    /**
     * §10 question 1: a code is redeemed, and a family refreshed, at the issuer that issued it; introspection,
     * wherever it is asked, names a token's own.
     */
    public function testWhatAHostIssuesIsUsedThereAlone(): void
    {
        $this->bootWithCustomDomains(['CLAVIA_DEV_AUTOLOGIN_EMAIL' => self::TEST_USER_EMAIL]);
        $this->user();
        $this->provenDomain();
        $this->confidentialClient([GrantType::AuthorizationCode, GrantType::RefreshToken]);
        $client = ['client_id' => self::TEST_CONFIDENTIAL_CLIENT_ID, 'client_secret' => self::TEST_CLIENT_SECRET];

        [$verifier, $challenge] = $this->makePkcePair();
        $code = $this->codeAt(self::DOMAIN, $challenge);
        $elsewhere = $this->post('/oauth2/token', $client + $this->tokenRequest($code, $verifier));
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $elsewhere->getStatusCode());
        self::assertSame('invalid_grant', self::json($elsewhere)['error']);

        [$verifier, $challenge] = $this->makePkcePair();
        $code = $this->codeAt(self::DOMAIN, $challenge);
        $issued = $this->post('/oauth2/token', $client + $this->tokenRequest($code, $verifier), host: self::DOMAIN);
        self::assertSame(StatusCodeInterface::STATUS_OK, $issued->getStatusCode(), (string) $issued->getBody());
        $tokens = self::json($issued);
        self::assertIsString($tokens['refresh_token']);
        self::assertIsString($tokens['access_token']);
        self::assertSame('https://' . self::DOMAIN, $this->verifiedIdToken($tokens['id_token'])['claims']['iss']);

        $refresh = $client + ['grant_type' => 'refresh_token', 'refresh_token' => $tokens['refresh_token']];
        $refusedElsewhere = $this->post('/oauth2/token', $refresh);
        self::assertSame('invalid_grant', self::json($refusedElsewhere)['error']);
        $refreshed = $this->post('/oauth2/token', $refresh, host: self::DOMAIN);
        self::assertSame(StatusCodeInterface::STATUS_OK, $refreshed->getStatusCode(), 'Nothing was spent elsewhere.');

        $introspected = self::json($this->post('/oauth2/introspect', $client + ['token' => $tokens['access_token']]));
        self::assertTrue($introspected['active']);
        self::assertSame('https://' . self::DOMAIN, $introspected['iss'], 'Its own issuer, asked elsewhere.');
    }

    /** A pushed request is read on the host it was pushed on alone. */
    public function testARequestPushedOnOneHostIsUnknownOnAnother(): void
    {
        $this->bootWithCustomDomains(['CLAVIA_DEV_AUTOLOGIN_EMAIL' => self::TEST_USER_EMAIL]);
        $this->user();
        $this->provenDomain();
        $this->confidentialClient();
        $client = ['client_id' => self::TEST_CONFIDENTIAL_CLIENT_ID, 'client_secret' => self::TEST_CLIENT_SECRET];
        [, $challenge] = $this->makePkcePair();

        $pushed = self::json($this->post(
            '/oauth2/par',
            $client + $this->authorizeParams($challenge, ['client_id' => self::TEST_CONFIDENTIAL_CLIENT_ID]),
            host: self::DOMAIN,
        ));
        self::assertIsString($pushed['request_uri']);
        $byReference = ['client_id' => self::TEST_CONFIDENTIAL_CLIENT_ID, 'request_uri' => $pushed['request_uri']];

        self::assertSame(
            StatusCodeInterface::STATUS_BAD_REQUEST,
            $this->get('/oauth2/authorize', $byReference)->getStatusCode(),
        );
        $this->extractCode($this->get('/oauth2/authorize', $byReference, self::DOMAIN));
    }

    /** A device request is approved and polled at the issuer it was asked of alone. */
    public function testADeviceAsksOneHostAndIsAnsweredThereAlone(): void
    {
        $this->bootWithCustomDomains();
        $this->provenDomain();
        $this->confidentialClient([GrantType::AuthorizationCode, GrantType::DeviceCode]);
        $client = ['client_id' => self::TEST_CONFIDENTIAL_CLIENT_ID, 'client_secret' => self::TEST_CLIENT_SECRET];

        $started = self::json($this->post('/oauth2/device/code', $client + ['scope' => 'openid'], host: self::DOMAIN));
        self::assertSame('https://' . self::DOMAIN . '/auth/device', $started['verification_uri']);
        self::assertIsString($started['device_code']);
        $poll = $client + [
            'grant_type' => 'urn:ietf:params:oauth:grant-type:device_code',
            'device_code' => $started['device_code'],
        ];

        self::assertSame('invalid_grant', self::json($this->post('/oauth2/token', $poll))['error']);
        self::assertSame(
            'authorization_pending',
            self::json($this->post('/oauth2/token', $poll, host: self::DOMAIN))['error'],
        );
    }

    private function codeAt(string $host, string $challenge): string
    {
        return $this->extractCode($this->get(
            '/oauth2/authorize',
            $this->authorizeParams($challenge, ['client_id' => self::TEST_CONFIDENTIAL_CLIENT_ID]),
            $host,
        ));
    }

    /** @param array<string, string> $environment */
    private function bootWithCustomDomains(array $environment = []): void
    {
        $this->boot($environment + [
            'CLAVIA_CUSTOM_DOMAINS' => 'true',
            'CLAVIA_CUSTOM_DOMAIN_TARGET' => 'edge.clavia.example',
        ]);
        $this->dns = new FakeDnsTxtRecords();
        $this->container()->setService(DnsTxtRecords::class, $this->dns);
        $this->clock = $this->freezeClock('2026-12-17T10:00:00Z');
    }

    /** The domain, added and proven by the system tenant's operators. */
    private function provenDomain(): void
    {
        $this->managementToken = $this->adminToken();
        $domain = self::json($this->api(RequestMethodInterface::METHOD_POST, '/api/v1/custom-domains', [
            'domain' => self::DOMAIN,
        ]));
        self::assertIsArray($domain['verification']);
        self::assertIsString($domain['verification']['value']);
        self::assertIsString($domain['id']);
        $this->dns->publish('_clavia-challenge.' . self::DOMAIN, $domain['verification']['value']);
        $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/custom-domains/' . $domain['id'] . '/verify');
        $this->managementToken = null;
    }

    private function discovery(): ResponseInterface
    {
        return $this->get('/.well-known/openid-configuration', host: self::DOMAIN);
    }

    private function askForACertificate(): int
    {
        return $this->request(
            RequestMethodInterface::METHOD_GET,
            '/tls/ask?domain=' . self::DOMAIN,
            [],
            'localhost:8081',
            serverParams: ['CLAVIA_LISTENER' => 'internal'],
        )->getStatusCode();
    }

    private function checkDomains(): string
    {
        /** @var ConsoleApplication $console */
        $console = $this->container()->get(ConsoleApplication::class);
        $console->setAutoExit(false);
        $tester = new ApplicationTester($console);
        self::assertSame(0, $tester->run(['command' => 'domains:check']), $tester->getDisplay());

        return $tester->getDisplay();
    }

    /** @return list<string> The custom domains' audit events, newest first. */
    private function domainEvents(): array
    {
        /** @var AuditLog $log */
        $log = $this->container()->get(AuditLog::class);
        $page = $this->inSystemTenant(static fn (): Page => $log->page(new AuditQuery(), PageRequest::of()));

        return array_values(array_filter(
            array_map(static fn (AuditEvent $event): string => $event->type->value, $page->items),
            static fn (string $type): bool => str_starts_with($type, 'custom_domain.'),
        ));
    }
}
