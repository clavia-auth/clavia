<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\E2e\Context;

use Behat\Behat\Context\Context;
use Behat\Behat\Hook\Scope\BeforeScenarioScope;
use Behat\Hook\BeforeScenario;
use Behat\Step\Given;
use Behat\Step\Then;
use Behat\Step\When;
use Fig\Http\Message\RequestMethodInterface;
use GuzzleHttp\Exception\ConnectException;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;

/**
 * A custom domain of {@see Stack::TENANT}, from outside (docs/design/multi-tenancy-organisations.md §5.4, #518): its
 * operator adds it through acme's Management API, publishes its `TXT` record in the stack's DNS ({@see Zone}), and
 * the domain serves acme, an issuer of its own, until the record lapses.
 *
 * A week cannot pass in a scenario: once the stack's check has found the record missing, the day it went missing is
 * moved a week back in the stack's database, as `redis-cli flushall` resets its throttle, and the check that follows
 * switches the domain off as it would after that week.
 *
 * @psalm-suppress MissingConstructor The scenario's hook gathers what this context shares, before any step.
 */
final class CustomDomainsContext implements Context
{
    /** How long the stack's scheduler (every two seconds) is given to look for the record again. */
    private const int WAIT_SECONDS = 30;

    private Stack $stack;
    private Browser $operator;
    private Browser $visitor;
    private Zone $zone;
    private string $token = '';
    private string $domain = '';
    private string $id = '';
    private string $challenge = '';

    #[BeforeScenario]
    public function gather(BeforeScenarioScope $scope): void
    {
        $this->stack = Contexts::of($scope, HttpContext::class)->browser()->stack();
        $this->operator = new Browser($this->stack);
        $this->visitor = new Browser($this->stack);
        $this->zone = new Zone($this->stack);
    }

    #[Given('acme\'s operator adds a custom domain under e2e-customer.test')]
    public function acmeAddsADomain(): void
    {
        $this->domain = 'login-' . bin2hex(random_bytes(5)) . '.' . Stack::CUSTOMER_ZONE;
        $added = $this->call(
            RequestMethodInterface::METHOD_POST,
            '/api/v1/custom-domains',
            ['domain' => $this->domain],
        );
        Check::same(201, $added->getStatusCode(), (string) $added->getBody());
        $domain = self::json($added);
        Check::same('pending', $domain['status'] ?? null, 'Added, pending.');
        Check::same('https://' . $this->domain, $domain['issuer'] ?? null);
        $verification = $domain['verification'] ?? null;
        $value = is_array($verification) ? ($verification['value'] ?? null) : null;
        $id = $domain['id'] ?? null;
        if (! is_array($verification) || ! is_string($value) || ! is_string($id)) {
            throw new RuntimeException('No record to publish: ' . (string) $added->getBody());
        }
        Check::same('_clavia-challenge.' . $this->domain, $verification['name'] ?? null);
        $this->challenge = $value;
        $this->id = $id;
    }

    #[Then('the domain serves nothing while its record is not found')]
    public function theDomainServesNothingYet(): void
    {
        Check::same(null, $this->discoveryStatus(), 'Pending: no certificate, no tenant.');
        $verify = $this->call(RequestMethodInterface::METHOD_POST, '/api/v1/custom-domains/' . $this->id . '/verify');
        Check::same(409, $verify->getStatusCode(), 'Not found: nothing changes.');
    }

    #[When('the record the domain names is published in its zone, and acme\'s operator asks for it to be looked for')]
    public function theRecordIsPublishedAndLookedFor(): void
    {
        $this->zone->publish('_clavia-challenge.' . $this->domain, $this->challenge);
        $verify = $this->call(RequestMethodInterface::METHOD_POST, '/api/v1/custom-domains/' . $this->id . '/verify');
        Check::same(200, $verify->getStatusCode(), (string) $verify->getBody());
        Check::same('verified', self::json($verify)['status'] ?? null);
    }

    #[Then('the domain serves acme\'s discovery, naming itself as the issuer, over a certificate got on demand')]
    public function theDomainServesAcme(): void
    {
        $discovery = $this->visitor->request(
            RequestMethodInterface::METHOD_GET,
            'https://' . $this->domain . '/.well-known/openid-configuration',
        );
        Check::same(200, $discovery->getStatusCode(), (string) $discovery->getBody());
        $document = self::json($discovery);
        Check::same('https://' . $this->domain, $document['issuer'] ?? null);
        Check::same('https://' . $this->domain . '/oauth2/token', $document['token_endpoint'] ?? null);
    }

    #[Then('acme\'s own sign-in host still names itself as the issuer')]
    public function acmesOwnHostStillServes(): void
    {
        $discovery = $this->visitor->request(
            RequestMethodInterface::METHOD_GET,
            $this->stack->authUrl('/.well-known/openid-configuration', Stack::TENANT),
        );
        Check::same($this->stack->authUrl('', Stack::TENANT), self::json($discovery)['issuer'] ?? null);
    }

    #[When('the record is withdrawn, and has been missing for a week')]
    public function theRecordLapses(): void
    {
        $this->zone->withdraw('_clavia-challenge.' . $this->domain);
        $this->until(fn (): bool => ($this->read()['failing_since'] ?? null) !== null, 'The check finds it missing.');
        $this->backdate();
    }

    #[Then('the domain serves nothing any more, and acme\'s operator reads it as lapsed')]
    public function theDomainServesNothingAnyMore(): void
    {
        $this->until(fn (): bool => ($this->read()['status'] ?? null) === 'lapsed', 'The check switches it off.');
        Check::same(null, $this->discoveryStatus(), 'No tenant is served there any more.');
    }

    /**
     * What the domain answers its discovery with: null for nothing at all, its certificate refused at the handshake
     * (none was ever got) or no tenant served there (`404`, a certificate got before kept by Caddy).
     */
    private function discoveryStatus(): ?int
    {
        try {
            $status = $this->visitor->request(
                RequestMethodInterface::METHOD_GET,
                'https://' . $this->domain . '/.well-known/openid-configuration',
            )->getStatusCode();
        } catch (ConnectException) {
            return null;
        }

        return $status === 404 ? null : $status;
    }

    /** @return array<array-key, mixed> The domain, as acme's operator reads it. */
    private function read(): array
    {
        $read = $this->call(RequestMethodInterface::METHOD_GET, '/api/v1/custom-domains/' . $this->id);
        Check::same(200, $read->getStatusCode(), (string) $read->getBody());

        return self::json($read);
    }

    /**
     * The day the record went missing, moved a week and a day back in the stack's database: the one step no request
     * takes.
     */
    private function backdate(): void
    {
        Check::matches('/^[a-z0-9.-]+$/D', $this->domain, 'A host name.');
        $process = proc_open(
            Stack::exec('db', [
                'psql', '-U', 'clavia', '-d', 'clavia', '-v', 'ON_ERROR_STOP=1', '-tA', '-c',
                "UPDATE tenant_domains SET failing_since = failing_since - interval '8 days' "
                . "WHERE name = '" . $this->domain . "' AND failing_since IS NOT NULL",
            ]),
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
        );
        if ($process === false) {
            throw new RuntimeException('Docker Compose does not run.');
        }
        $output = (string) stream_get_contents($pipes[1]) . (string) stream_get_contents($pipes[2]);
        Check::same(0, proc_close($process), $output);
        Check::includes('UPDATE 1', $output, 'The domain\'s row.');
    }

    /** Wait for the stack's scheduler, which looks for the records every two seconds. */
    private function until(callable $done, string $what): void
    {
        $deadline = time() + self::WAIT_SECONDS;
        while (! $done()) {
            if (time() > $deadline) {
                throw new RuntimeException(sprintf('Not within %d seconds: %s', self::WAIT_SECONDS, $what));
            }
            sleep(1);
        }
    }

    /** @param array<string, mixed>|null $body */
    private function call(string $method, string $path, ?array $body = null): ResponseInterface
    {
        return $this->operator->request($method, $this->stack->managementUrl($path, Stack::TENANT), [
            'headers' => ['Authorization' => 'Bearer ' . $this->token()],
        ] + ($body === null ? [] : ['json' => $body]));
    }

    /** A token for acme's Management API, from its bootstrap client. */
    private function token(): string
    {
        if ($this->token !== '') {
            return $this->token;
        }
        $response = $this->operator->request(
            RequestMethodInterface::METHOD_POST,
            $this->stack->authUrl('/oauth2/token', Stack::TENANT),
            [
                'headers' => [
                    'Authorization' => 'Basic ' . base64_encode($this->stack->tenantCredentials(Stack::TENANT)),
                ],
                'form_params' => [
                    'grant_type' => 'client_credentials',
                    'audience' => $this->stack->managementUrl('/api/v1/', Stack::TENANT),
                ],
            ],
        );
        Check::same(200, $response->getStatusCode(), (string) $response->getBody());
        $token = self::json($response)['access_token'] ?? null;
        if (! is_string($token)) {
            throw new RuntimeException('No access token: ' . (string) $response->getBody());
        }

        return $this->token = $token;
    }

    /** @return array<array-key, mixed> */
    private static function json(ResponseInterface $response): array
    {
        return (array) json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR);
    }
}
