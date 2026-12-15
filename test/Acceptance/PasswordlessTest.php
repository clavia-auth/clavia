<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Adapter\Primary\Http\Auth\PasswordlessPages;
use Clavia\Application\Authentication\Mfa\TotpSeeds;
use Clavia\Application\Port\Mailer;
use Clavia\Application\Port\MailOutbox;
use Clavia\Application\Port\RenderedMail;
use Clavia\Domain\Authentication\AuthenticationMethod;
use Clavia\Domain\Authentication\LocalPath;
use Clavia\Domain\Authentication\Mfa\MfaFactor;
use Clavia\Domain\Authentication\Mfa\MfaFactorRepository;
use Clavia\Domain\Authentication\Mfa\Totp;
use Clavia\Domain\Authentication\Mfa\TotpSecret;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\Registration\ClientRegistration;
use Clavia\Domain\Client\Registration\ClientRegistrationRepository;
use Clavia\Domain\Client\Registration\RegistrationAccess;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Identity\User;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\RandomSource;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\RecordingMailer;
use ClaviaTest\Support\LoginFixtures;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\OidcFixtures;
use DateTimeImmutable;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * Passwordless sign-in — a one-time code or a sign-in link sent by email.
 *
 * The test environment's mail backend is the console one: every message lands in the
 * development outbox, where each test reads the code or the link as a person would read
 * their email.
 */
final class PasswordlessTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use LoginFixtures;
    use OidcFixtures;
    use MachineFixtures;
    use ManagementFixtures;

    private const string EMAIL = 'ada@clavia.dev';
    private const string SESSION_COOKIE = 'clavia_session';
    private const string CODE_COOKIE = 'clavia_passwordless';
    private const string BRANDED_STYLE = '<link rel="stylesheet" href="&#x2F;auth&#x2F;branding&#x2F;'
        . self::TEST_CLIENT_ID . '&#x2F;style.css&#x3F;v&#x3D;0f766e">';

    // ── What the login page offers ──────────────────────────────────────────────

    /**
     * One address field serves every way in (#409): the code and the link are buttons that send the password
     * form's own fields elsewhere (`formaction`), so the address is typed once and nothing needs script.
     */
    public function testTheLoginPageOffersACodeAndALinkOnThePasswordFormsAddress(): void
    {
        $page = (string) $this->get('/auth/login')->getBody();

        self::assertSame(1, substr_count($page, 'type="email"'), 'One address field.');
        self::assertStringContainsString('<form id="sign-in" method="post" action="/auth/login"', $page);
        self::assertStringContainsString(
            '<button type="submit" form="sign-in" formaction="/auth/passwordless/start" name="mode" value="code"'
            . ' class="secondary">Email me a sign-in code</button>',
            $page,
        );
        self::assertStringContainsString(
            '<button type="submit" form="sign-in" formaction="/auth/passwordless/start" name="mode" value="link"'
            . ' class="secondary">Email me a sign-in link</button>',
            $page,
        );
        self::assertStringNotContainsString('passwordless-email', $page);
        self::assertSame(
            1,
            preg_match_all('/<button (?![^>]*class=)[^>]*>/', self::card($page)),
            'One primary button: Sign in.',
        );
    }

    /** What the page's code button sends: the password form whole, its password field included. */
    public function testTheCodeButtonSendsThePasswordFormAndItsPasswordGoesNowhere(): void
    {
        $page = $this->get('/auth/login');
        $typed = 'a password typed before changing my mind';

        $started = $this->post('/auth/passwordless/start', [
            'csrf_token' => self::csrfTokenFrom($page),
            'state' => '',
            'email' => self::EMAIL,
            'password' => $typed,
            'mode' => 'code',
        ]);

        self::assertSame(
            StatusCodeInterface::STATUS_SEE_OTHER,
            $started->getStatusCode(),
            (string) $started->getBody(),
        );
        self::assertSame(PasswordlessPages::CODE_PATH, $started->getHeaderLine('Location'));
        $mail = $this->lastMail();
        self::assertSame(self::EMAIL, $mail->to);
        self::assertStringNotContainsString($typed, $mail->text . $mail->subject);
        self::assertFalse($this->logger->hasRecordContaining($typed), 'Never logged.');
        self::assertNull(
            $this->users()->findByEmail(ConnectionName::defaultPool(), self::EMAIL),
            'No account was made in the pool from what was typed.',
        );
    }

    /** Without the password, the emailed sign-in is the form's own, and its code button the primary one. */
    public function testWithoutAPasswordTheCodeIsTheFormsOwnButton(): void
    {
        $this->publicClient();
        $this->restrictTo(ConnectionName::EMAIL);
        $state = $this->loginStateForTheClient();

        $page = (string) $this->get('/auth/login', ['state' => $state])->getBody();

        self::assertSame(1, substr_count($page, 'type="email"'));
        self::assertStringNotContainsString('type="password"', $page);
        self::assertStringContainsString('<form id="sign-in" method="post" action="/auth/passwordless/start"', $page);
        self::assertStringContainsString(
            '<button type="submit" name="mode" value="code">Email me a sign-in code</button>',
            $page,
        );
        self::assertStringContainsString(
            '<button type="submit" name="mode" value="link" class="secondary">Email me a sign-in link</button>',
            $page,
        );
        self::assertStringNotContainsString('formaction=', $page);
        self::assertSame(
            1,
            preg_match_all('/<button (?![^>]*class=)[^>]*>/', self::card($page)),
            'One primary button: the code.',
        );
    }

    public function testNotOfferedWhenTheServerCannotSendEmail(): void
    {
        $this->boot(['CLAVIA_EMAIL_BACKEND' => 'none']);

        self::assertStringNotContainsString('Email me a sign-in code', (string) $this->get('/auth/login')->getBody());
        $refused = $this->start();
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $refused->getStatusCode());
        self::assertStringContainsString('not available for this application', (string) $refused->getBody());
    }

    public function testNotOfferedToAnApplicationThatDisablesIt(): void
    {
        $this->publicClient();
        $this->restrictTo(ConnectionName::DEFAULT_POOL);
        $state = $this->loginStateForTheClient();

        self::assertStringNotContainsString(
            'Email me a sign-in code',
            (string) $this->get('/auth/login', ['state' => $state])->getBody(),
        );
        $refused = $this->start(state: $state);
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $refused->getStatusCode());
        self::assertStringContainsString('not available for this application', (string) $refused->getBody());
        self::assertSame([], $this->outbox()->recent(10), 'Refused, not merely hidden: nothing was sent.');
    }

    /** The request expired while the page was open: no code or link goes out (#218). */
    public function testNothingIsSentForARequestThatExpired(): void
    {
        $this->publicClient();
        $state = $this->loginStateForTheClient();
        $page = $this->get('/auth/login', ['state' => $state]);
        $this->forgetLoginState($state);

        $refused = $this->post('/auth/passwordless/start', [
            'email' => self::EMAIL,
            'mode' => 'link',
            'csrf_token' => self::csrfTokenFrom($page),
            'state' => $state,
        ]);

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $refused->getStatusCode());
        self::assertStringContainsString('Sign-in expired', (string) $refused->getBody());
        self::assertSame([], $this->outbox()->recent(10));
    }

    // ── A code ──────────────────────────────────────────────────────────────────

    public function testACodeSignsInAndCreatesTheAccount(): void
    {
        $started = $this->start();

        self::assertSame(
            StatusCodeInterface::STATUS_SEE_OTHER,
            $started->getStatusCode(),
            (string) $started->getBody(),
        );
        self::assertSame('/auth/passwordless/code', $started->getHeaderLine('Location'));
        self::assertNotNull($this->cookie(self::CODE_COOKIE, '/auth'));
        $page = $this->get('/auth/passwordless/code');
        self::assertSame(StatusCodeInterface::STATUS_OK, $page->getStatusCode());
        self::assertStringContainsString('<h1>Enter the code we emailed</h1>', (string) $page->getBody());
        self::assertStringContainsString(
            'To <strong>' . self::EMAIL . '</strong>. It works only in this browser.',
            (string) $page->getBody(),
        );
        $mail = $this->lastMail();
        self::assertSame(self::EMAIL, $mail->to);
        self::assertStringContainsString('sign-in code', $mail->subject);

        $signedIn = $this->submitCode(self::codeIn($mail));

        self::assertSame(
            StatusCodeInterface::STATUS_SEE_OTHER,
            $signedIn->getStatusCode(),
            (string) $signedIn->getBody(),
        );
        // Nothing to return to: the login page, which says who is signed in.
        self::assertSame(LocalPath::DEFAULT, $signedIn->getHeaderLine('Location'));
        $account = $this->users()->findByEmail(ConnectionName::email(), self::EMAIL);
        self::assertNotNull($account);
        self::assertNull($account->passwordHash());
        self::assertTrue($account->isEmailVerified());
        $session = $this->session($this->cookie(self::SESSION_COOKIE));
        self::assertNotNull($session);
        self::assertTrue($session->userId->equals($account->id));
        self::assertSame('email', $session->connection->value);
        self::assertSame([AuthenticationMethod::OneTimePassword], $session->methods);
        self::assertNull($this->cookie(self::CODE_COOKIE, '/auth'), 'The challenge cookie is cleared.');
    }

    public function testASecondSignInReusesTheAccount(): void
    {
        $this->start();
        $this->submitCode(self::codeIn($this->lastMail()));
        $first = $this->users()->findByEmail(ConnectionName::email(), self::EMAIL);
        $this->clearCookies();

        $this->start(strtoupper(self::EMAIL));
        $this->submitCode(self::codeIn($this->lastMail()));

        self::assertNotNull($first);
        self::assertTrue($this->session($this->cookie(self::SESSION_COOKIE))?->userId->equals($first->id));
        self::assertSame(1, $this->users()->countIn(ConnectionName::email()));
    }

    public function testTypedCodesTolerateSpaces(): void
    {
        $this->start();
        $code = self::codeIn($this->lastMail());

        $signedIn = $this->submitCode(' ' . substr($code, 0, 3) . ' ' . substr($code, 3) . ' ');

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $signedIn->getStatusCode());
        self::assertNotNull($this->cookie(self::SESSION_COOKIE));
    }

    public function testAWrongCodeIsRefusedAndABudgetEndsTheChallenge(): void
    {
        $this->boot(['CLAVIA_PASSWORDLESS_MAX_ATTEMPTS' => '3']);
        $this->start();
        $code = self::codeIn($this->lastMail());
        $wrong = $code === '000000' ? '111111' : '000000';

        foreach ([1, 2] as $attempt) {
            $refused = $this->submitCode($wrong);
            self::assertSame(
                StatusCodeInterface::STATUS_UNAUTHORIZED,
                $refused->getStatusCode(),
                'attempt ' . $attempt,
            );
            self::assertStringContainsString('not valid', (string) $refused->getBody());
        }
        $ended = $this->submitCode($wrong);
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $ended->getStatusCode());
        self::assertSame('/auth/login', $ended->getHeaderLine('Location'));

        $dead = $this->submitCode($code);
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $dead->getStatusCode());
        self::assertSame('/auth/login', $dead->getHeaderLine('Location'));
        self::assertNull($this->cookie(self::SESSION_COOKIE));
    }

    public function testACodeOnlyWorksInTheBrowserThatAsked(): void
    {
        $this->start();
        $code = self::codeIn($this->lastMail());
        $handle = $this->cookie(self::CODE_COOKIE, '/auth');
        self::assertNotNull($handle);

        $this->clearCookies();
        $elsewhere = $this->submitCode($code);

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $elsewhere->getStatusCode());
        self::assertSame('/auth/login', $elsewhere->getHeaderLine('Location'));
        self::assertNull($this->cookie(self::SESSION_COOKIE));

        $this->setCookie(self::CODE_COOKIE, $handle, '/auth');
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $this->submitCode($code)->getStatusCode());
        self::assertNotNull($this->cookie(self::SESSION_COOKIE), 'Still alive where it was asked.');
    }

    public function testACodeIsSingleUse(): void
    {
        $this->start();
        $code = self::codeIn($this->lastMail());
        $handle = $this->cookie(self::CODE_COOKIE, '/auth');
        self::assertNotNull($handle);
        $this->submitCode($code);
        self::assertNotNull($this->cookie(self::SESSION_COOKIE));

        $this->clearCookies();
        $this->setCookie(self::CODE_COOKIE, $handle, '/auth');
        $again = $this->submitCode($code);

        self::assertSame('/auth/login', $again->getHeaderLine('Location'));
        self::assertNull($this->cookie(self::SESSION_COOKIE));
    }

    /**
     * "Email me a sign-in link instead": one primary button, Sign in; the link is a second form, posting the
     * address the code went to and the request's handle, so nothing is typed again and the request goes on.
     */
    public function testTheCodePageOffersALinkInsteadToTheSameAddressForTheSameRequest(): void
    {
        $this->publicClient();
        $state = $this->loginStateForTheClient();
        $this->start(state: $state);

        $page = (string) $this->get('/auth/passwordless/code')->getBody();

        self::assertSame(
            1,
            preg_match_all('/<button (?![^>]*class=)[^>]*>/', self::card($page)),
            'One primary button: Sign in.',
        );
        self::assertStringContainsString(
            '<form method="post" action="/auth/passwordless/start" class="hint aside">',
            $page,
        );
        self::assertStringContainsString(
            '<input type="hidden" name="email" value="' . self::EMAIL . '">',
            html_entity_decode($page),
        );
        self::assertStringContainsString(
            'Rather open a link? <button type="submit" name="mode" value="link" class="link">'
            . 'Email me a sign-in link instead</button>',
            $page,
        );
        preg_match('~action="/auth/passwordless/start".*?name="state" value="([^"]*)"~s', $page, $carried);
        self::assertSame($state, $carried[1] ?? null);
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]+$/D', $state);
        self::assertStringContainsString('<a href="&#x2F;auth&#x2F;login&#x3F;state&#x3D;' . $state . '">', $page);

        $sent = $this->post('/auth/passwordless/start', [
            'csrf_token' => self::csrfTokenFrom($this->get('/auth/passwordless/code')),
            'state' => $state,
            'email' => self::EMAIL,
            'mode' => 'link',
        ]);

        self::assertSame(StatusCodeInterface::STATUS_OK, $sent->getStatusCode(), (string) $sent->getBody());
        self::assertStringContainsString('<h1>Check your email</h1>', (string) $sent->getBody());
        $signedIn = $this->confirmLink(self::tokenIn($this->lastMail()));
        self::assertStringStartsWith('/oauth2/authorize?', $signedIn->getHeaderLine('Location'), 'The same request.');
    }

    public function testTheCodePageWithoutAChallengeSendsBackToTheLoginPage(): void
    {
        $response = $this->get('/auth/passwordless/code');

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $response->getStatusCode());
        self::assertSame('/auth/login', $response->getHeaderLine('Location'));
    }

    // ── A link ──────────────────────────────────────────────────────────────────

    public function testALinkSignsInFromAnyBrowser(): void
    {
        $sent = $this->start(mode: 'link');
        self::assertSame(StatusCodeInterface::STATUS_OK, $sent->getStatusCode(), (string) $sent->getBody());
        self::assertStringContainsString('<h1>Check your email</h1>', (string) $sent->getBody());
        // How long it works, as the mail says.
        self::assertStringContainsString(
            'We sent a sign-in link to <strong>' . self::EMAIL . '</strong>. Open it on any device within 15 minutes.',
            (string) $sent->getBody(),
        );
        $mail = $this->lastMail();
        self::assertStringContainsString('Sign in to', $mail->subject);
        self::assertStringContainsString('expires in 15 minutes', $mail->text);
        $token = self::tokenIn($mail);

        $this->clearCookies();
        $signedIn = $this->confirmLink($token);

        self::assertSame(
            StatusCodeInterface::STATUS_SEE_OTHER,
            $signedIn->getStatusCode(),
            (string) $signedIn->getBody(),
        );
        $session = $this->session($this->cookie(self::SESSION_COOKIE));
        self::assertSame('email', $session?->connection->value);
        self::assertSame([AuthenticationMethod::OneTimePassword], $session->methods ?? null);
    }

    public function testOpeningTheLinkDoesNotSpendIt(): void
    {
        $this->start(mode: 'link');
        $token = self::tokenIn($this->lastMail());

        $opened = $this->get('/auth/passwordless/verify', ['token' => $token]);
        $openedAgain = $this->get('/auth/passwordless/verify', ['token' => $token]);

        self::assertSame(StatusCodeInterface::STATUS_OK, $opened->getStatusCode());
        self::assertStringContainsString('<h1>Sign in as ' . self::EMAIL . '?</h1>', (string) $openedAgain->getBody());
        // Nothing to name: the sign-in serves no application.
        self::assertStringContainsString('This signs you in on this device.', (string) $openedAgain->getBody());
        self::assertStringContainsString('>Sign in</button>', (string) $openedAgain->getBody());
        self::assertNull($this->cookie(self::SESSION_COOKIE));
        self::assertSame(
            StatusCodeInterface::STATUS_SEE_OTHER,
            $this->confirmLink($token)->getStatusCode(),
            'A preview spent nothing.',
        );
    }

    /** The page a link opens on names the application it signs in to, which an operator registered. */
    public function testTheLinksPageNamesTheApplicationItSignsInTo(): void
    {
        $this->publicClient();
        $this->start(mode: 'link', state: $this->loginStateForTheClient());

        $page = (string) $this->get('/auth/passwordless/verify', ['token' => self::tokenIn($this->lastMail())])
            ->getBody();

        self::assertStringContainsString('<h1>Sign in as ' . self::EMAIL . '?</h1>', $page);
        self::assertStringContainsString('To <strong>Test public client</strong>, on this device.', $page);
        self::assertStringContainsString(
            'If you did not ask for this link, close this page: nobody is signed in.',
            $page,
        );
    }

    // ── The application's look and languages on the passwordless pages (#438) ──

    public function testTheCodePageWearsTheApplicationsLookAndItsLanguages(): void
    {
        $this->brandedClient();
        $this->start(state: $this->loginStateForTheClient(['ui_locales' => 'fr']));

        $page = $this->codePage();

        self::assertSame(StatusCodeInterface::STATUS_OK, $page->getStatusCode(), (string) $page->getBody());
        self::assertStringContainsString(self::BRANDED_STYLE, (string) $page->getBody());
        self::assertStringContainsString('<p class="brand-name">Acme Reports</p>', (string) $page->getBody());
        self::assertSame('fr', $page->getHeaderLine('Content-Language'));
    }

    public function testTheLinksPageWearsItInAnyBrowserUntilTheLinkIsSpent(): void
    {
        $this->brandedClient();
        $this->start(mode: 'link', state: $this->loginStateForTheClient(['ui_locales' => 'fr']));
        $token = self::tokenIn($this->lastMail());
        $this->clearCookies();

        $page = $this->get(PasswordlessPages::VERIFY_PATH, ['token' => $token]);

        self::assertStringContainsString(self::BRANDED_STYLE, (string) $page->getBody());
        self::assertSame('fr', $page->getHeaderLine('Content-Language'));

        $this->confirmLink($token);
        $this->clearCookies();
        $spent = $this->get(PasswordlessPages::VERIFY_PATH, ['token' => $token]);
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $spent->getStatusCode());
        self::assertStringNotContainsString('/auth/branding/', (string) $spent->getBody());
        self::assertStringNotContainsString('Acme Reports', (string) $spent->getBody());
    }

    public function testAnUnvettedApplicationsLookNeverReachesThem(): void
    {
        $this->brandedClient();
        $this->container()->get(ClientRegistrationRepository::class)->add(new ClientRegistration(
            ClientId::fromString(self::TEST_CLIENT_ID),
            Digest::of('a registration access token'),
            null,
            new DateTimeImmutable(),
            access: RegistrationAccess::Open,
        ));
        $state = $this->loginStateForTheClient();

        $this->start(state: $state);
        $code = (string) $this->codePage()->getBody();
        $this->start(mode: 'link', state: $state);
        $token = self::tokenIn($this->lastMail());
        $link = (string) $this->get(PasswordlessPages::VERIFY_PATH, ['token' => $token])->getBody();

        foreach ([$code, $link] as $page) {
            self::assertStringNotContainsString('/auth/branding/', $page);
            self::assertStringNotContainsString('Acme Reports', $page);
        }
    }

    public function testALeftoverChallengeDressesNoOtherPage(): void
    {
        $this->brandedClient();
        $this->start(state: $this->loginStateForTheClient());
        self::assertNotNull($this->cookie(self::CODE_COOKIE));

        $other = $this->request(RequestMethodInterface::METHOD_GET, '/auth/password/forgot', ['Accept' => 'text/html']);

        self::assertSame(StatusCodeInterface::STATUS_OK, $other->getStatusCode());
        self::assertStringNotContainsString('/auth/branding/', (string) $other->getBody());
    }

    public function testALinkIsSingleUse(): void
    {
        $this->start(mode: 'link');
        $token = self::tokenIn($this->lastMail());
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $this->confirmLink($token)->getStatusCode());

        $this->clearCookies();
        $again = $this->post('/auth/passwordless/verify', [
            'token' => $token,
            'csrf_token' => self::csrfTokenFrom($this->get('/auth/login')),
        ]);

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $again->getStatusCode());
        self::assertStringContainsString('<h1>This link no longer works</h1>', (string) $again->getBody());
        self::assertStringContainsString('It was used already, or it expired.', (string) $again->getBody());
        self::assertSame(
            StatusCodeInterface::STATUS_BAD_REQUEST,
            $this->get('/auth/passwordless/verify', ['token' => $token])->getStatusCode(),
        );
    }

    public function testAnUnknownLinkIsRefused(): void
    {
        $response = $this->get('/auth/passwordless/verify', ['token' => 'no-such-link']);

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode());
        $body = (string) $response->getBody();
        self::assertStringContainsString('<h1>This link no longer works</h1>', $body);
        // One way on: start again, the page's one button.
        self::assertStringContainsString('<a class="button" href="/auth/login">Start again</a>', $body);
        self::assertStringNotContainsString('role="alert"', $body);
        self::assertSame(
            StatusCodeInterface::STATUS_BAD_REQUEST,
            $this->get('/auth/passwordless/verify')->getStatusCode(),
        );
    }

    public function testTheCodeBrowsersHandleIsNoLink(): void
    {
        $this->start();
        $handle = $this->cookie(self::CODE_COOKIE, '/auth');
        self::assertNotNull($handle);

        $response = $this->get('/auth/passwordless/verify', ['token' => $handle]);

        self::assertSame(
            StatusCodeInterface::STATUS_BAD_REQUEST,
            $response->getStatusCode(),
            'Holding the cookie is not having read the code.',
        );
    }

    // ── Limits and refusals ─────────────────────────────────────────────────────

    public function testSendsAreRateLimited(): void
    {
        $this->boot(['CLAVIA_PASSWORDLESS_SEND_LIMIT' => '2']);

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $this->start()->getStatusCode());
        self::assertSame(StatusCodeInterface::STATUS_OK, $this->start(mode: 'link')->getStatusCode());
        $third = $this->start();

        self::assertSame(StatusCodeInterface::STATUS_TOO_MANY_REQUESTS, $third->getStatusCode());
        self::assertStringContainsString('Too many', (string) $third->getBody());
        self::assertCount(2, $this->outbox()->recent(10));
    }

    public function testGarbageIsRefusedWithoutSending(): void
    {
        $badAddress = $this->start('not-an-email');
        $badMode = $this->start(mode: 'pigeon');

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $badAddress->getStatusCode());
        self::assertStringContainsString('Enter the email address', (string) $badAddress->getBody());
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $badMode->getStatusCode());
        self::assertSame([], $this->outbox()->recent(10));
    }

    public function testAFormWithoutItsCsrfTokenSendsNothing(): void
    {
        $this->get('/auth/login');

        $response = $this->post('/auth/passwordless/start', ['email' => self::EMAIL, 'mode' => 'code']);

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $response->getStatusCode());
        self::assertSame([], $this->outbox()->recent(10));
    }

    public function testMailThatCannotLeaveIsSaidPlainly(): void
    {
        $this->boot();
        $this->container()->setService(Mailer::class, new RecordingMailer(failing: true));

        $response = $this->start();

        self::assertSame(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE, $response->getStatusCode());
        self::assertStringContainsString('not available right now', (string) $response->getBody());
        self::assertNull($this->cookie(self::CODE_COOKIE, '/auth'));
    }

    public function testAPasswordAccountWithTheSameAddressIsADifferentAccount(): void
    {
        $passwordAccount = $this->user();

        $this->start(self::TEST_USER_EMAIL);
        $this->submitCode(self::codeIn($this->lastMail()));

        $mailboxAccount = $this->users()->findByEmail(ConnectionName::email(), self::TEST_USER_EMAIL);
        self::assertNotNull($mailboxAccount);
        self::assertFalse($mailboxAccount->id->equals($passwordAccount->id));
        self::assertTrue($this->session($this->cookie(self::SESSION_COOKIE))?->userId->equals($mailboxAccount->id));
    }

    public function testADisabledAccountCannotSignIn(): void
    {
        $this->start();
        $this->submitCode(self::codeIn($this->lastMail()));
        $this->clearCookies();
        $account = $this->users()->findByEmail(ConnectionName::email(), self::EMAIL);
        self::assertNotNull($account);
        $account->deactivate($this->container()->get(Clock::class)->now());
        $this->users()->save($account);

        $this->start();
        $response = $this->submitCode(self::codeIn($this->lastMail()));

        self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $response->getStatusCode());
        self::assertStringContainsString('disabled', (string) $response->getBody());
        self::assertNull($this->cookie(self::SESSION_COOKIE));
    }

    // ── With the rest of the sign-in ────────────────────────────────────────────

    public function testPasswordlessCompletesAnAuthorizationRequest(): void
    {
        $this->publicClient();
        $state = $this->loginStateForTheClient();

        $this->start(state: $state);
        $signedIn = $this->submitCode(self::codeIn($this->lastMail()));

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $signedIn->getStatusCode());
        self::assertStringStartsWith('/oauth2/authorize?', $signedIn->getHeaderLine('Location'));
        self::assertNull($this->loginState($state), 'The login page handle is spent.');
        $back = $this->get('/oauth2/authorize', self::locationQuery($signedIn));
        self::assertNotSame('', $this->extractCode($back));
    }

    public function testTheIdTokenReportsAOneTimePassword(): void
    {
        $this->publicClient();
        $this->start();
        $this->submitCode(self::codeIn($this->lastMail()));

        $token = $this->completeFlow('openid email');
        $claims = $this->verifiedIdToken($token['id_token'] ?? null)['claims'];

        self::assertSame(['otp'], $claims['amr'] ?? null);
        // The address the code went to is verified; userinfo says so — the ID token names
        // the person by `sub` alone.
        $accessToken = $token['access_token'] ?? null;
        self::assertIsString($accessToken);
        $userinfo = self::json(
            $this->request(
                RequestMethodInterface::METHOD_GET,
                '/oidc/userinfo',
                ['Authorization' => 'Bearer ' . $accessToken],
            ),
        );
        self::assertSame(self::EMAIL, $userinfo['email'] ?? null);
        self::assertTrue($userinfo['email_verified'] ?? null);
    }

    public function testASecondFactorStillApplies(): void
    {
        $this->start();
        $this->submitCode(self::codeIn($this->lastMail()));
        $account = $this->users()->findByEmail(ConnectionName::email(), self::EMAIL);
        self::assertNotNull($account);
        $this->confirmSecondFactor($account);
        $this->clearCookies();

        $this->start(mode: 'link');
        $response = $this->confirmLink(self::tokenIn($this->lastMail()));

        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $response->getStatusCode());
        self::assertSame('/auth/mfa', $response->getHeaderLine('Location'));
        self::assertNotNull($this->cookie('clavia_mfa', '/auth'));
        self::assertNull($this->cookie(self::SESSION_COOKIE));
    }

    // ── Administration ──────────────────────────────────────────────────────────

    public function testTheEmailConnectionIsBuiltIn(): void
    {
        $this->adminToken();

        $email = self::json($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/connections/email'));
        self::assertSame('passwordless', $email['strategy']);
        self::assertTrue($email['usable']);
        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->api(RequestMethodInterface::METHOD_DELETE, '/api/v1/connections/email')->getStatusCode(),
        );
        $sms = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/connections', [
            'name' => 'sms',
            'display_name' => 'SMS',
            'strategy' => 'passwordless',
        ]);
        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $sms->getStatusCode());

        $this->boot(['CLAVIA_EMAIL_BACKEND' => 'none']);
        $this->adminToken();
        $email = self::json($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/connections/email'));
        self::assertFalse($email['configured']);
        self::assertFalse($email['usable']);
    }

    // ── Helpers ─────────────────────────────────────────────────────────────────

    /** Fill in the login page's email form and press one of its two buttons. */
    /** The test application, named and coloured by an operator, so its pages wear its look. */
    private function brandedClient(): void
    {
        $this->publicClient();
        $this->adminToken();
        $changed = $this->api(
            RequestMethodInterface::METHOD_PATCH,
            '/api/v1/clients/' . self::TEST_CLIENT_ID,
            ['name' => 'Acme Reports', 'accent_color' => '#0f766e'],
        );
        self::assertSame(StatusCodeInterface::STATUS_OK, $changed->getStatusCode(), (string) $changed->getBody());
    }

    /** The code page, as the browser holding the challenge's cookie asks for it. */
    private function codePage(): ResponseInterface
    {
        return $this->request(
            RequestMethodInterface::METHOD_GET,
            PasswordlessPages::CODE_PATH,
            ['Accept' => 'text/html'],
        );
    }

    private function start(string $email = self::EMAIL, string $mode = 'code', ?string $state = null): ResponseInterface
    {
        $page = $this->get('/auth/login', $state === null ? [] : ['state' => $state]);

        return $this->post('/auth/passwordless/start', [
            'email' => $email,
            'mode' => $mode,
            'csrf_token' => self::csrfTokenFrom($page),
            'state' => $state ?? '',
        ]);
    }

    private function submitCode(string $code): ResponseInterface
    {
        return $this->post('/auth/passwordless/code', [
            'code' => $code,
            'csrf_token' => self::csrfTokenFrom($this->get('/auth/login')),
        ]);
    }

    /** Open the link, then press "Sign in" on the page it opens on. */
    private function confirmLink(string $token): ResponseInterface
    {
        $page = $this->get('/auth/passwordless/verify', ['token' => $token]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $page->getStatusCode(), (string) $page->getBody());

        return $this->post(
            '/auth/passwordless/verify',
            ['token' => $token, 'csrf_token' => self::csrfTokenFrom($page)],
        );
    }

    /** The page's card, without the language and colour-scheme buttons below it. */
    private static function card(string $page): string
    {
        $start = (int) strpos($page, '<main');

        return substr($page, $start, (int) strpos($page, '</main>') - $start);
    }

    private function outbox(): MailOutbox
    {
        return $this->container()->get(MailOutbox::class);
    }

    private function lastMail(): RenderedMail
    {
        $mail = $this->outbox()->recent(1)[0] ?? null;
        self::assertNotNull($mail, 'Nothing was sent.');

        return $mail;
    }

    private static function codeIn(RenderedMail $mail): string
    {
        self::assertSame(1, preg_match('/\b(\d{6})\b/', $mail->text, $match), $mail->text);

        return $match[1];
    }

    private static function tokenIn(RenderedMail $mail): string
    {
        $link = '~https://auth\.clavia\.test/auth/passwordless/verify\?token=([A-Za-z0-9_-]+)~';
        self::assertSame(1, preg_match($link, $mail->text, $match), $mail->text);

        return $match[1];
    }

    private function users(): UserRepository
    {
        return $this->container()->get(UserRepository::class);
    }

    private function restrictTo(string ...$names): void
    {
        $clients = $this->container()->get(ClientRepository::class);
        $client = $clients->find(ClientId::fromString(self::TEST_CLIENT_ID));
        self::assertNotNull($client);
        $clients->save($client->withConnections(array_values(array_map(ConnectionName::fromString(...), $names))));
    }

    /** Start an authorization request with nobody signed in; the login page's handle. */
    /** @param array<string, string> $overrides */
    private function loginStateForTheClient(array $overrides = []): string
    {
        [, $challenge] = $this->makePkcePair();
        $response = $this->get('/oauth2/authorize', $this->authorizeParams($challenge, $overrides));
        self::assertSame(
            StatusCodeInterface::STATUS_SEE_OTHER,
            $response->getStatusCode(),
            (string) $response->getBody(),
        );
        $state = self::locationQuery($response)['state'] ?? null;
        self::assertIsString($state);

        return $state;
    }

    private function confirmSecondFactor(User $user): void
    {
        /** @var TotpSeeds $seeds */
        $seeds = $this->container()->get(TotpSeeds::class);
        $secret = TotpSecret::generate($this->container()->get(RandomSource::class));
        $now = new \DateTimeImmutable();
        $factor = MfaFactor::stage($user->id, $seeds->seal($user->id, $secret), $now);
        self::assertTrue($factor->accept($secret, Totp::codeAt($secret, $now), $now));
        $factor->confirm($now);
        $this->container()->get(MfaFactorRepository::class)->save($factor);
    }
}
