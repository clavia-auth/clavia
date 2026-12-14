<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Application\Port\MailOutbox;
use Clavia\Application\Port\PasskeyVerifier;
use Clavia\Application\Port\RenderedMail;
use Clavia\Domain\Audit\AuditEventType;
use Clavia\Domain\Audit\AuditLog;
use Clavia\Domain\Audit\AuditQuery;
use Clavia\Domain\Authentication\Passkey\CoseAlgorithm;
use Clavia\Domain\Authentication\Passkey\Passkey;
use Clavia\Domain\Authentication\Passkey\PasskeyId;
use Clavia\Domain\Authentication\Passkey\PasskeyName;
use Clavia\Domain\Authentication\Passkey\PasskeyRepository;
use Clavia\Domain\Authentication\Passkey\RelyingParty;
use Clavia\Domain\Authentication\Passkey\WebAuthnChallenge;
use Clavia\Domain\Authentication\Passkey\WebAuthnPurpose;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Identity\User;
use Clavia\Domain\Identity\UserRepository;
use Clavia\Domain\Shared\Base64Url;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\PageRequest;
use Clavia\Domain\Shared\RandomSource;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\LoginFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\SoftwareAuthenticator;
use DateTimeImmutable;
use Fig\Http\Message\StatusCodeInterface;

/**
 * Signing in with passkeys only (docs/design/passkey-policies.md §5.5, slice 4): a person who just
 * signed in with a passkey removes their password, and gets one back only through a reset link.
 */
final class RemovePasswordTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use LoginFixtures;

    private const string SESSION_COOKIE = 'clavia_session';

    private FrozenClock $clock;

    private SoftwareAuthenticator $authenticator;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->clock = $this->freezeClock();
        $this->authenticator = SoftwareAuthenticator::generate(CoseAlgorithm::ES256);
    }

    public function testAPersonSignedInWithAPasskeyRemovesTheirPassword(): void
    {
        $user = $this->userWithAPasskey();
        $this->signInWithPasskey($user);
        $page = $this->get('/auth/passkeys');
        self::assertStringContainsString('Sign in with passkeys only', (string) $page->getBody());
        self::assertNotNull($this->account()->passwordChangedAt());

        $removed = $this->post('/auth/password/remove', ['csrf_token' => self::csrfTokenFrom($page)]);

        self::assertSame('/auth/passkeys', $removed->getHeaderLine('Location'));
        self::assertNull($this->account()->passwordHash());
        self::assertNull($this->account()->passwordChangedAt(), 'When it was set goes with it.');
        self::assertSame(1, $this->audited(AuditEventType::UserPasswordRemoved));
        // The session that did it stays, and the page no longer offers it.
        self::assertNotNull($this->session($this->cookie(self::SESSION_COOKIE)));
        self::assertStringNotContainsString(
            'Sign in with passkeys only',
            (string) $this->get('/auth/passkeys')->getBody(),
        );
    }

    public function testASessionThatTypedThePasswordCannotRemoveIt(): void
    {
        // Whoever stole a password must not be able to take it from its owner (§7), even with the
        // passkey as their second factor.
        $user = $this->userWithAPasskey();
        $this->submitLogin(nextUrl: '/auth/after');
        $mfa = $this->get('/auth/mfa');
        self::assertSame(1, preg_match('#data-webauthn-get="([^"]+)"#', (string) $mfa->getBody(), $match));
        /** @var array{challenge: string} $options */
        $options = json_decode(html_entity_decode($match[1], ENT_QUOTES | ENT_HTML5), true, flags: JSON_THROW_ON_ERROR);
        $this->post('/auth/mfa/passkey', [
            'credential' => $this->authenticator->authenticate(
                WebAuthnChallenge::reconstitute(
                    Base64Url::decode($options['challenge']),
                    WebAuthnPurpose::SecondFactor,
                    $user->id,
                    Digest::of('unused by the authenticator'),
                    new DateTimeImmutable('+5 minutes'),
                ),
                $this->container()->get(RelyingParty::class),
                $user->id,
            ),
            'csrf_token' => self::csrfTokenFrom($mfa),
        ]);
        self::assertSame(
            ['pwd', 'hwk', 'mfa'],
            array_map(
                static fn ($m): string => $m->value,
                $this->session($this->cookie(self::SESSION_COOKIE))?->methods ?? [],
            ),
        );
        $page = $this->get('/auth/passkeys');

        $refused = $this->post('/auth/password/remove', ['csrf_token' => self::csrfTokenFrom($page)]);

        self::assertStringStartsWith('/auth/login', $refused->getHeaderLine('Location'));
        self::assertNotNull($this->account()->passwordHash());
    }

    public function testASignInWithAPasskeyTooLongAgoSignsInAgain(): void
    {
        $user = $this->userWithAPasskey();
        $this->signInWithPasskey($user);
        $this->clock->advance(601);
        $page = $this->get('/auth/passkeys');

        $refused = $this->post('/auth/password/remove', ['csrf_token' => self::csrfTokenFrom($page)]);

        self::assertStringStartsWith('/auth/login?state=', $refused->getHeaderLine('Location'));
        self::assertNotNull($this->account()->passwordHash());
    }

    public function testWithoutACsrfTokenNothingHappens(): void
    {
        $user = $this->userWithAPasskey();
        $this->signInWithPasskey($user);

        $this->post('/auth/password/remove', []);

        self::assertNotNull($this->account()->passwordHash());
    }

    public function testAnAccountWithoutAPasskeyIsNotOfferedItAndKeepsItsPassword(): void
    {
        $this->user();
        $this->submitLogin(nextUrl: '/auth/after');
        $page = $this->get('/auth/passkeys');
        self::assertStringNotContainsString('Sign in with passkeys only', (string) $page->getBody());

        $kept = $this->post('/auth/password/remove', ['csrf_token' => self::csrfTokenFrom($page)]);

        self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $kept->getStatusCode());
        self::assertStringContainsString('cannot do without its password', (string) $kept->getBody());
        self::assertNotNull($this->account()->passwordHash());
    }

    public function testAfterwardsThePasswordIsRefusedAsAWrongOneAndAnOldResetLinkIsDead(): void
    {
        $user = $this->userWithAPasskey();
        $this->post('/auth/password/forgot', [
            'email' => self::TEST_USER_EMAIL,
            'csrf_token' => self::csrfTokenFrom($this->get('/auth/password/forgot')),
            'state' => '',
        ]);
        $oldLink = self::linkIn($this->lastMail());
        $this->removePassword($user);
        $this->clearCookies();

        self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $this->submitLogin()->getStatusCode());
        $stale = $this->get($oldLink);
        self::assertStringNotContainsString('Choose a new password', (string) $stale->getBody());
    }

    public function testTheLastPasskeyIsThenTheOnlyWayInAndCannotBeRemoved(): void
    {
        $user = $this->userWithAPasskey();
        $this->removePassword($user);
        $page = $this->get('/auth/passkeys');
        $id = $this->container()->get(PasskeyRepository::class)->ofUser($user->id)[0]->id->value;

        $refused = $this->post('/auth/passkeys/' . $id . '/remove', ['csrf_token' => self::csrfTokenFrom($page)]);

        self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $refused->getStatusCode());
        self::assertCount(1, $this->container()->get(PasskeyRepository::class)->ofUser($user->id));
    }

    public function testAResetLinkGivesAPasswordBackAndThePasskeyIsThenAsked(): void
    {
        $user = $this->userWithAPasskey();
        $this->removePassword($user);
        $this->clearCookies();
        $this->post('/auth/password/forgot', [
            'email' => self::TEST_USER_EMAIL,
            'csrf_token' => self::csrfTokenFrom($this->get('/auth/password/forgot')),
            'state' => '',
        ]);
        $link = self::linkIn($this->lastMail());
        $form = $this->get($link);
        parse_str((string) parse_url($link, PHP_URL_QUERY), $query);
        $this->post('/auth/password/reset', [
            'token' => (string) ($query['token'] ?? ''),
            'password' => 'a brand new passphrase',
            'csrf_token' => self::csrfTokenFrom($form),
        ]);
        self::assertNotNull($this->account()->passwordHash());

        $signedIn = $this->submitLogin(password: 'a brand new passphrase', nextUrl: '/auth/after');

        // A mailbox is not a way in: the passkey, or a recovery code, follows the new password.
        self::assertSame('/auth/mfa', $signedIn->getHeaderLine('Location'));
    }

    // ── What the tests above are made of ────────────────────────────────────────

    private function userWithAPasskey(): User
    {
        $user = $this->user();
        $rp = $this->container()->get(RelyingParty::class);
        $random = $this->container()->get(RandomSource::class);
        $registration = WebAuthnChallenge::forRegistration($random, $user->id, $this->clock->now(), 300);
        $verified = $this->container()->get(PasskeyVerifier::class)->verifyRegistration(
            $this->authenticator->register($registration, $rp),
            $registration,
            $rp,
        );
        $this->container()->get(PasskeyRepository::class)->save(Passkey::register(
            PasskeyId::generate($random),
            $user->id,
            $verified->credentialId,
            $verified->publicKey,
            $verified->algorithm,
            $verified->signCount,
            $verified->transports,
            $verified->aaguid,
            $verified->backupEligible,
            $verified->backedUp,
            PasskeyName::fromString('Laptop'),
            $this->clock->now(),
        ));

        return $user;
    }

    /** From the login page's passkey ceremony, as `passkeys.js` does it. */
    private function signInWithPasskey(User $user): void
    {
        $page = $this->get('/auth/login');
        self::assertSame(1, preg_match('#data-webauthn-get="([^"]+)"#', (string) $page->getBody(), $match));
        /** @var array{challenge: string} $options */
        $options = json_decode(html_entity_decode($match[1], ENT_QUOTES | ENT_HTML5), true, flags: JSON_THROW_ON_ERROR);
        $signedIn = $this->post('/auth/passkey', [
            'credential' => $this->authenticator->authenticate(
                WebAuthnChallenge::reconstitute(
                    Base64Url::decode($options['challenge']),
                    WebAuthnPurpose::SignIn,
                    null,
                    Digest::of('unused by the authenticator'),
                    new DateTimeImmutable('+5 minutes'),
                ),
                $this->container()->get(RelyingParty::class),
                $user->id,
            ),
            'state' => '',
            'csrf_token' => self::csrfTokenFrom($page),
        ]);
        self::assertSame(
            StatusCodeInterface::STATUS_SEE_OTHER,
            $signedIn->getStatusCode(),
            (string) $signedIn->getBody(),
        );
        self::assertNotNull($this->session($this->cookie(self::SESSION_COOKIE)));
    }

    private function removePassword(User $user): void
    {
        $this->signInWithPasskey($user);
        $page = $this->get('/auth/passkeys');
        $this->post('/auth/password/remove', ['csrf_token' => self::csrfTokenFrom($page)]);
        self::assertNull($this->account()->passwordHash());
    }

    private function account(): User
    {
        $user = $this->container()->get(UserRepository::class)
            ->findByEmail(ConnectionName::defaultPool(), self::TEST_USER_EMAIL);
        self::assertNotNull($user);

        return $user;
    }

    private function lastMail(): RenderedMail
    {
        $mail = $this->container()->get(MailOutbox::class)->recent(1)[0] ?? null;
        self::assertNotNull($mail, 'Nothing was sent.');

        return $mail;
    }

    private static function linkIn(RenderedMail $mail): string
    {
        self::assertSame(1, preg_match('#https://[^/\s]+(/auth/[a-z/-]+\?token=[A-Za-z0-9_-]+)#', $mail->text, $match));

        return $match[1];
    }

    private function audited(AuditEventType $type): int
    {
        return $this->container()->get(AuditLog::class)->page(
            new AuditQuery(types: [$type]),
            PageRequest::of(1, 50),
        )->total;
    }
}
