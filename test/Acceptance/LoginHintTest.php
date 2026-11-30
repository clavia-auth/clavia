<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Connection\ConnectionRepository;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\LoginFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * `login_hint` (OpenID Connect Core §3.1.2.1, #297): an application that already knows which address the
 * person will use says so, and the form starts filled in. A hint and nothing else — it identifies nobody,
 * opens nothing, and is never a reason to refuse a request.
 */
final class LoginHintTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use LoginFixtures;

    private const string HINTED = 'ada@example.test';

    public function testTheLoginFormStartsFilledWithTheAddressTheApplicationSuggested(): void
    {
        $this->publicClient();

        $page = $this->page($this->authorize(['login_hint' => self::HINTED]));

        self::assertSame(self::HINTED, self::addressFieldOf($page));
    }

    public function testAPushedRequestCarriesItToo(): void
    {
        $this->publicClient();
        $pushed = $this->post(
            '/oauth2/par',
            $this->authorizeParams($this->makePkcePair()[1], ['login_hint' => self::HINTED]),
        );
        self::assertSame(StatusCodeInterface::STATUS_CREATED, $pushed->getStatusCode(), (string) $pushed->getBody());
        $requestUri = self::json($pushed)['request_uri'];
        self::assertIsString($requestUri);

        $page = $this->page(
            $this->get('/oauth2/authorize', ['client_id' => self::TEST_CLIENT_ID, 'request_uri' => $requestUri]),
        );

        self::assertSame(self::HINTED, self::addressFieldOf($page));
    }

    public function testTheSignUpFormStartsFilledWithItAsWell(): void
    {
        $this->publicClient();
        $this->openSignUp();
        $login = $this->page($this->authorize(['login_hint' => self::HINTED]));

        $signUp = $this->browse('/auth/signup?state=' . rawurlencode(self::stateOf($login)));

        self::assertSame(StatusCodeInterface::STATUS_OK, $signUp->getStatusCode());
        self::assertSame(self::HINTED, self::addressFieldOf($signUp));
    }

    /** What the person typed is what they get back: the application's guess never overwrites it. */
    public function testARefusedAttemptKeepsWhatWasTyped(): void
    {
        $this->user();
        $this->publicClient();
        $login = $this->page($this->authorize(['login_hint' => self::HINTED]));

        $refused = $this->post('/auth/login', [
            'email' => 'somebody.else@example.test',
            'password' => 'not the password',
            'csrf_token' => self::csrfTokenFrom($login),
            'state' => self::stateOf($login),
        ]);

        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $refused->getStatusCode());
        self::assertSame('somebody.else@example.test', self::addressFieldOf($refused));
        self::assertStringNotContainsString(self::HINTED, self::text($refused));
    }

    /**
     * A hint says nothing about whether that address has an account: the page is the same for one that
     * does and one that does not, as every other sign-in answer is.
     */
    public function testTheFormIsTheSameWhetherTheAddressHasAnAccountOrNot(): void
    {
        $this->user();
        $this->publicClient();

        $known = self::withoutTokens(self::text($this->page($this->authorize([
            'login_hint' => self::TEST_USER_EMAIL,
        ]))));
        $unknown = self::withoutTokens(self::text($this->page($this->authorize([
            'login_hint' => self::HINTED,
        ]))));

        self::assertSame(str_replace(self::TEST_USER_EMAIL, self::HINTED, $known), $unknown);
    }

    /** It is a hint: what this server cannot fill a field with is dropped, and the request goes on. */
    public function testAnUnusableHintIsDroppedRatherThanRefused(): void
    {
        $this->publicClient();

        foreach (['ada', '+33123456789', '<script>alert(1)</script>', str_repeat('a', 300), ''] as $hint) {
            $page = $this->page($this->authorize(['login_hint' => $hint]));

            self::assertSame(StatusCodeInterface::STATUS_OK, $page->getStatusCode(), $hint);
            self::assertStringNotContainsString('alert(1)', self::text($page), $hint);
            self::assertSame('', self::addressFieldOf($page), $hint);
        }
    }

    public function testAPageReachedWithNoRequestIsNotFilledIn(): void
    {
        $this->publicClient();
        $this->page($this->authorize(['login_hint' => self::HINTED]));

        $page = $this->browse('/auth/login');

        self::assertSame('', self::addressFieldOf($page));
    }

    // ── Helpers ─────────────────────────────────────────────────────────────────

    /** @param array<string, string> $overrides */
    private function authorize(array $overrides = []): ResponseInterface
    {
        return $this->get('/oauth2/authorize', $this->authorizeParams($this->makePkcePair()[1], $overrides));
    }

    /** Follow the authorization endpoint to the page it sends the browser to. */
    private function page(ResponseInterface $redirect): ResponseInterface
    {
        self::assertSame(
            StatusCodeInterface::STATUS_SEE_OTHER,
            $redirect->getStatusCode(),
            (string) $redirect->getBody(),
        );

        return $this->browse($redirect->getHeaderLine('Location'));
    }

    private function browse(string $path): ResponseInterface
    {
        return $this->request(RequestMethodInterface::METHOD_GET, $path, ['Accept' => 'text/html']);
    }

    private function openSignUp(): void
    {
        $connections = $this->container()->get(ConnectionRepository::class);
        self::assertInstanceOf(ConnectionRepository::class, $connections);
        $pool = $connections->find(ConnectionName::defaultPool());
        self::assertNotNull($pool);
        $connections->save($pool->switched(null, null, null, true, false));
    }

    /** The page as a person's browser shows it: every value on these pages is escaped where it is printed. */
    private static function text(ResponseInterface $page): string
    {
        return html_entity_decode((string) $page->getBody(), ENT_QUOTES | ENT_HTML5);
    }

    /** What the form's address field is filled with, '' when it is empty. */
    private static function addressFieldOf(ResponseInterface $page): string
    {
        preg_match('/<input id="email"[^>]*value="([^"]*)"/', self::text($page), $found);

        return $found[1] ?? '';
    }

    private static function stateOf(ResponseInterface $login): string
    {
        preg_match('/name="state" value="([^"]+)"/', (string) $login->getBody(), $found);

        return $found[1] ?? '';
    }

    /**
     * The page without what changes between two renderings of it: the CSRF token, the handle of the held
     * request wherever it is carried, and the passkey ceremony it opens. The ceremony's options are JSON, so
     * that one is matched up to the attribute that follows it rather than to the next quotation mark.
     */
    private static function withoutTokens(string $page): string
    {
        $scrubbed = (string) preg_replace('/(name="(?:csrf_token|state)" value=)"[^"]*"/', '$1""', $page);
        $scrubbed = (string) preg_replace(
            '/data-webauthn-get=".*?" data-webauthn-conditional/s',
            'data-webauthn-get="" data-webauthn-conditional',
            $scrubbed,
        );

        return (string) preg_replace('/\?state=[^"&]*/', '?state=', $scrubbed);
    }
}
