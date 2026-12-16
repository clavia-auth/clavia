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
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWKSet;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Psr\Http\Message\ResponseInterface;

/**
 * Two tenants on one stack, from outside (docs/design/multi-tenancy.md §8, slice 13): the system tenant at
 * auth.clavia.test and {@see Stack::TENANT} at auth.acme.clavia.test, each its own OpenID provider. The same
 * address is an account in each, with a password of its own; what one tenant issues (an ID token, an access
 * token, a session, a Management API token) means nothing to the other.
 *
 * A tenant is named `null` for the system tenant, its slug otherwise.
 *
 * @psalm-suppress MissingConstructor The scenario's hook gathers what this context shares, before any step.
 */
final class TenantsContext implements Context
{
    private Stack $stack;
    /** @var array<string, Browser> Each tenant's operator, calling its Management API. */
    private array $operators = [];
    /** @var array<string, string> Each tenant's Management API token. */
    private array $tokens = [];
    /** @var array<string, Person> The same address, an account in each tenant. */
    private array $people = [];
    /** @var array<string, Application> */
    private array $applications = [];

    /** The browser of the person, which signs in to acme. */
    private Browser $browser;
    private string $verifier = '';
    private string $nonce = '';
    /** @var array<string, mixed> What acme's token endpoint answered. */
    private array $issued = [];
    private string $acmeToken = '';

    #[BeforeScenario]
    public function gather(BeforeScenarioScope $scope): void
    {
        $this->browser = Contexts::of($scope, HttpContext::class)->browser();
        $this->stack = $this->browser->stack();
    }

    #[Given('the same address has an account in the system tenant and in acme, each with its own password')]
    public function theSameAddressInBothTenants(): void
    {
        $email = 'e2e-tenants-' . bin2hex(random_bytes(6)) . '@clavia.test';
        foreach ([null, Stack::TENANT] as $tenant) {
            $password = 'pw-' . bin2hex(random_bytes(12));
            $created = $this->call($tenant, RequestMethodInterface::METHOD_POST, '/api/v1/users', [
                'email' => $email,
                'password' => $password,
                'email_verified' => true,
            ]);
            $this->people[self::key($tenant)] = new Person((string) $created['id'], $email, $password);
        }
        Check::notSame(
            $this->person(null)->id,
            $this->person(Stack::TENANT)->id,
            'the same address is one account in each tenant',
        );
    }

    #[Given('each tenant has an application redirecting to :redirectUri')]
    public function eachTenantHasAnApplication(string $redirectUri): void
    {
        foreach ([null, Stack::TENANT] as $tenant) {
            $created = $this->call($tenant, RequestMethodInterface::METHOD_POST, '/api/v1/clients', [
                'name' => 'End to end tenants ' . bin2hex(random_bytes(4)),
                'client_type' => 'public',
                'token_endpoint_auth_method' => 'none',
                'redirect_uris' => [$redirectUri],
                'grant_types' => ['authorization_code'],
                'response_types' => ['code'],
                'is_first_party' => true,
                'connections' => ['password'],
            ]);
            $this->applications[self::key($tenant)] = new Application((string) $created['client_id'], $redirectUri);
        }
    }

    #[When('the person signs in to acme\'s application with acme\'s password')]
    public function thePersonSignsInToAcme(): void
    {
        $tenant = Stack::TENANT;
        $person = $this->person($tenant);
        $page = $this->loginPage($this->browser, $tenant);
        $this->postLogin($this->browser, $tenant, $page, $person->password);
        $code = $this->codeFrom($this->browser, $tenant);

        $application = $this->application($tenant);
        $response = $this->browser->request(
            RequestMethodInterface::METHOD_POST,
            $this->stack->authUrl('/oauth2/token', $tenant),
            ['form_params' => [
                'grant_type' => 'authorization_code',
                'client_id' => $application->clientId,
                'redirect_uri' => $application->redirectUri,
                'code' => $code,
                'code_verifier' => $this->verifier,
            ]],
        );
        Check::same(200, $response->getStatusCode(), (string) $response->getBody());
        /** @var array<string, mixed> $issued */
        $issued = json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR);
        $this->issued = $issued;
    }

    #[Then('the ID token names acme\'s issuer, and verifies against acme\'s keys but not the system tenant\'s')]
    public function theIdTokenIsAcmes(): void
    {
        $jws = new CompactSerializer()->unserialize(self::string($this->issued, 'id_token'));
        $verifier = new JWSVerifier(new AlgorithmManager([new RS256()]));

        Check::that($verifier->verify($jws, $this->jwks(Stack::TENANT), 0)->isVerified(), 'not by acme\'s keys');
        Check::that(! $verifier->verify($jws, $this->jwks(null), 0)->isVerified(), 'by the system tenant\'s keys');
        /** @var array<string, mixed> $claims */
        $claims = json_decode((string) $jws->getPayload(), true, flags: JSON_THROW_ON_ERROR);
        Check::same($this->stack->authUrl('', Stack::TENANT), $claims['iss'] ?? null);
        Check::same($this->person(Stack::TENANT)->id, $claims['sub'] ?? null, 'acme\'s account');
        Check::same($this->nonce, $claims['nonce'] ?? null);
    }

    #[Then('acme\'s userinfo accepts the access token, and the system tenant\'s refuses it')]
    public function userinfoIsAcmesAlone(): void
    {
        $token = self::string($this->issued, 'access_token');
        $ask = fn (?string $tenant): ResponseInterface => $this->browser->request(
            RequestMethodInterface::METHOD_GET,
            $this->stack->authUrl('/oidc/userinfo', $tenant),
            ['headers' => ['Authorization' => 'Bearer ' . $token]],
        );

        $acme = $ask(Stack::TENANT);
        Check::same(200, $acme->getStatusCode(), (string) $acme->getBody());
        $system = $ask(null);
        Check::same(401, $system->getStatusCode(), (string) $system->getBody());
        Check::includes('invalid_token', $system->getHeaderLine('WWW-Authenticate'));
    }

    #[Then('acme\'s session, sent to the system tenant, signs nobody in')]
    public function acmesSessionMeansNothingToTheSystemTenant(): void
    {
        $cookies = $this->browser->cookieHeaderFor('auth.' . Stack::TENANT . '.' . Stack::DOMAIN);
        Check::that($cookies !== '', 'acme set no cookie');

        // Another browser, carrying acme's cookies to the system tenant as a thief would.
        $thief = new Browser($this->stack);
        $this->loginPage($thief, null, ['Cookie' => $cookies]);
    }

    #[Then('acme\'s password does not sign the person in to the system tenant, but the system tenant\'s does')]
    public function eachPasswordIsItsTenants(): void
    {
        $browser = new Browser($this->stack);
        $page = $this->loginPage($browser, null);
        $refused = $this->postLogin($browser, null, $page, $this->person(Stack::TENANT)->password);
        Check::same(401, $refused->getStatusCode(), 'acme\'s password was not refused at the system tenant');
        Check::same('', $refused->getHeaderLine('Location'), 'a refusal sends the browser nowhere');

        $page = $this->loginPage($browser, null);
        $this->postLogin($browser, null, $page, $this->person(null)->password);
        $this->codeFrom($browser, null);
    }

    #[When('acme\'s bootstrap client takes a token for acme\'s Management API')]
    public function acmesBootstrapClientTakesAToken(): void
    {
        $this->acmeToken = $this->token(Stack::TENANT);
    }

    #[Then('acme\'s Management API knows the address by acme\'s account alone')]
    public function acmesApiKnowsAcmesAccount(): void
    {
        $found = $this->call(
            Stack::TENANT,
            RequestMethodInterface::METHOD_GET,
            '/api/v1/users?' . http_build_query(['q' => $this->person(Stack::TENANT)->email]),
            null,
            200,
        );
        /** @var list<array{id: string}> $items */
        $items = $found['items'] ?? [];
        Check::same([$this->person(Stack::TENANT)->id], array_column($items, 'id'));
    }

    #[Then('the system tenant\'s Management API refuses that token')]
    public function theSystemTenantsApiRefusesAcmesToken(): void
    {
        $response = $this->operator(null)->request(
            RequestMethodInterface::METHOD_GET,
            $this->stack->managementUrl('/api/v1/users'),
            ['headers' => ['Authorization' => 'Bearer ' . $this->acmeToken]],
        );
        Check::same(401, $response->getStatusCode(), (string) $response->getBody());
        Check::includes('invalid_token', $response->getHeaderLine('WWW-Authenticate'));
    }

    #[Then('acme\'s management host has no tenants to manage')]
    public function acmeHasNoTenantsApi(): void
    {
        $response = $this->operator(Stack::TENANT)->request(
            RequestMethodInterface::METHOD_GET,
            $this->stack->managementUrl('/api/v1/tenants', Stack::TENANT),
            ['headers' => ['Authorization' => 'Bearer ' . $this->acmeToken]],
        );
        Check::same(404, $response->getStatusCode(), (string) $response->getBody());
    }

    /**
     * Start an authorization request at a tenant with whatever the browser carries, and stop at its login
     * page: whoever the request comes from, nobody is signed in there.
     *
     * @param array<string, string> $headers
     */
    private function loginPage(Browser $browser, ?string $tenant, array $headers = []): LoginPage
    {
        $application = $this->application($tenant);
        $this->verifier = self::base64Url(random_bytes(48));
        $this->nonce = bin2hex(random_bytes(8));
        $query = http_build_query([
            'response_type' => 'code',
            'client_id' => $application->clientId,
            'redirect_uri' => $application->redirectUri,
            'scope' => 'openid email',
            'state' => bin2hex(random_bytes(8)),
            'nonce' => $this->nonce,
            'code_challenge' => self::base64Url(hash('sha256', $this->verifier, true)),
            'code_challenge_method' => 'S256',
        ]);
        $browser->request(
            RequestMethodInterface::METHOD_GET,
            $this->stack->authUrl('/oauth2/authorize?' . $query, $tenant),
            ['headers' => $headers],
        );
        $page = $browser->follow(self::toTheApplication($application));
        Check::same(200, $page->getStatusCode(), 'not the login page: ' . $page->getHeaderLine('Location'));
        $html = (string) $page->getBody();
        Check::same(1, preg_match('/name="csrf_token" value="([^"]+)"/', $html, $csrf), 'no login form');
        preg_match('/name="state" value="([^"]*)"/', $html, $handle);

        return new LoginPage($html, $csrf[1], $handle[1] ?? '');
    }

    private function postLogin(Browser $browser, ?string $tenant, LoginPage $page, string $password): ResponseInterface
    {
        return $browser->request(RequestMethodInterface::METHOD_POST, $this->stack->authUrl('/auth/login', $tenant), [
            'form_params' => [
                'email' => $this->person($tenant)->email,
                'password' => $password,
                'csrf_token' => $page->csrfToken,
                'state' => $page->handle,
            ],
        ]);
    }

    /** Follow a sign-in to the application's redirect, from the tenant's issuer, and keep its code. */
    private function codeFrom(Browser $browser, ?string $tenant): string
    {
        $application = $this->application($tenant);
        $answer = $browser->follow(self::toTheApplication($application));
        Check::same(302, $answer->getStatusCode(), 'not signed in: ' . substr((string) $answer->getBody(), 0, 300));
        $location = $browser->location();
        Check::startsWith($application->redirectUri . '?', $location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        Check::same($this->stack->authUrl('', $tenant), $query['iss'] ?? null, 'the issuer is the tenant\'s');
        $code = $query['code'] ?? null;
        Check::string($code, 'a code');

        return $code;
    }

    private static function toTheApplication(Application $application): callable
    {
        return static fn (string $target): bool => str_starts_with($target, $application->redirectUri);
    }

    private function jwks(?string $tenant): JWKSet
    {
        $response = $this->browser->request(
            RequestMethodInterface::METHOD_GET,
            $this->stack->authUrl('/oidc/jwks.json', $tenant),
        );
        Check::same(200, $response->getStatusCode());

        return JWKSet::createFromJson((string) $response->getBody());
    }

    /**
     * Call a tenant's Management API with its operator's token.
     *
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>
     */
    private function call(?string $tenant, string $method, string $path, ?array $body, int $expected = 201): array
    {
        $response = $this->operator($tenant)->request($method, $this->stack->managementUrl($path, $tenant), [
            'headers' => ['Authorization' => 'Bearer ' . $this->token($tenant)],
        ] + ($body === null ? [] : ['json' => $body]));
        Check::same($expected, $response->getStatusCode(), sprintf('%s %s: %s', $method, $path, $response->getBody()));

        /** @var array<string, mixed> */
        return json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR);
    }

    /** A token for a tenant's Management API, from the system tenant's machine client or acme's bootstrap one. */
    private function token(?string $tenant): string
    {
        $key = self::key($tenant);
        if (isset($this->tokens[$key])) {
            return $this->tokens[$key];
        }
        $credentials = $tenant === null ? $this->stack->machineCredentials() : $this->stack->tenantCredentials($tenant);
        $response = $this->operator($tenant)->request(
            RequestMethodInterface::METHOD_POST,
            $this->stack->authUrl('/oauth2/token', $tenant),
            [
                'headers' => ['Authorization' => 'Basic ' . base64_encode($credentials)],
                'form_params' => [
                    'grant_type' => 'client_credentials',
                    'audience' => $this->stack->managementUrl('/api/v1/', $tenant),
                ],
            ],
        );
        Check::same(200, $response->getStatusCode(), (string) $response->getBody());

        return $this->tokens[$key] = self::string(
            (array) json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR),
            'access_token',
        );
    }

    private function operator(?string $tenant): Browser
    {
        return $this->operators[self::key($tenant)] ??= new Browser($this->stack);
    }

    private function person(?string $tenant): Person
    {
        return $this->people[self::key($tenant)] ?? throw new \LogicException('No person in that tenant yet.');
    }

    private function application(?string $tenant): Application
    {
        return $this->applications[self::key($tenant)] ?? throw new \LogicException('No application there yet.');
    }

    private static function key(?string $tenant): string
    {
        return $tenant ?? '(system)';
    }

    /** @param array<array-key, mixed> $values */
    private static function string(array $values, string $name): string
    {
        $value = $values[$name] ?? null;
        Check::string($value, $name);

        return $value;
    }

    private static function base64Url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
