<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Primary\Http\Shared;

use Clavia\Adapter\Primary\Http\Shared\LanguageChoice;
use Clavia\Application\Authentication\HeldRequests;
use Clavia\Domain\Authentication\LoginState;
use Clavia\Domain\Authentication\PasswordlessChallenge;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\OAuth2\UiLocales;
use Clavia\Domain\Shared\Language;
use Clavia\Domain\Shared\Languages;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryConsentStateStore;
use ClaviaTest\Support\Fake\InMemoryLoginStateStore;
use ClaviaTest\Support\Fake\InMemoryMfaChallengeStore;
use ClaviaTest\Support\Fake\InMemoryOrganizationRepository;
use ClaviaTest\Support\Fake\InMemoryPasswordlessChallengeStore;
use ClaviaTest\Support\Fake\InMemoryPushedAuthorizationRequestStore;
use Laminas\Diactoros\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** A page's language from `Accept-Language` (RFC 9110 §12.5.4), or the default. */
final class LanguageChoiceTest extends TestCase
{
    #[DataProvider('headers')]
    public function testTheBrowsersPreferenceChoosesAmongTheOfferedLanguages(string $header, string $expected): void
    {
        $choice = new LanguageChoice(Languages::of(
            [Language::fromString('en'), Language::fromString('fr')],
            Language::fromString('en'),
        ));

        $chosen = $choice(new ServerRequest(headers: $header === '' ? [] : ['Accept-Language' => $header]));

        self::assertSame($expected, $chosen->tag);
    }

    /** @return iterable<string, array{string, string}> */
    public static function headers(): iterable
    {
        yield 'none: the default' => ['', 'en'];
        yield 'French' => ['fr', 'fr'];
        yield 'a regional French' => ['fr-CA', 'fr'];
        yield 'the first one offered' => ['de-DE, fr;q=0.8, en;q=0.5', 'fr'];
        yield 'by weight, not by order' => ['en;q=0.4, fr;q=0.9', 'fr'];
        yield 'ties in the order sent' => ['fr;q=0.5, en;q=0.5', 'fr'];
        yield 'q=0 means not this' => ['fr;q=0, en;q=0.1', 'en'];
        yield 'nothing offered: the default' => ['de, it', 'en'];
        yield 'a wildcard: the default' => ['*', 'en'];
        yield 'a malformed weight is skipped' => ['fr;q=high, en', 'en'];
        yield 'beyond ten ranges is not read' => ['a,b,c,d,e,f,g,h,i,j, fr', 'en'];
        yield 'spaces and case' => ['  FR-ca ; Q = 0.7 ', 'fr'];
    }

    /** docs/design/translated-sign-in-pages.md §5.1: what the request asked for, before the browser. */
    public function testTheLanguagesTheHeldRequestAskedForComeFirst(): void
    {
        $clock = new FrozenClock();
        $loginStates = new InMemoryLoginStateStore($clock);
        $challenges = new InMemoryMfaChallengeStore($clock);
        $loginStates->put('held', new LoginState('/oauth2/authorize', null, UiLocales::fromString('de fr-CA')));
        $loginStates->put('unasked', new LoginState('/oauth2/authorize'));
        $choice = new LanguageChoice(
            Languages::of([Language::fromString('en'), Language::fromString('fr')], Language::fromString('en')),
            new HeldRequests(
                $loginStates,
                new InMemoryConsentStateStore($clock),
                $challenges,
                new InMemoryPasswordlessChallengeStore($clock),
                new InMemoryPushedAuthorizationRequestStore($clock),
                new InMemoryOrganizationRepository(),
            ),
        );
        $english = ['Accept-Language' => 'en'];

        self::assertSame('fr', $choice(new ServerRequest(uri: '/auth/login?state=held', headers: $english))->tag);
        self::assertSame('en', $choice(new ServerRequest(uri: '/auth/login?state=unasked', headers: $english))->tag);
        self::assertSame('en', $choice(new ServerRequest(uri: '/auth/login?state=unknown', headers: $english))->tag);
    }

    /** docs/design/translated-sign-in-pages.md §5.1: the person's choice, before the request and the browser. */
    public function testThePersonsChoiceComesFirst(): void
    {
        $clock = new FrozenClock();
        $loginStates = new InMemoryLoginStateStore($clock);
        $loginStates->put('held', new LoginState('/oauth2/authorize', null, UiLocales::fromString('fr')));
        $choice = new LanguageChoice(
            Languages::of([Language::fromString('en'), Language::fromString('fr')], Language::fromString('en')),
            new HeldRequests(
                $loginStates,
                new InMemoryConsentStateStore($clock),
                new InMemoryMfaChallengeStore($clock),
                new InMemoryPasswordlessChallengeStore($clock),
                new InMemoryPushedAuthorizationRequestStore($clock),
                new InMemoryOrganizationRepository(),
            ),
        );
        $request = static fn (string $cookie): ServerRequest => new ServerRequest(
            uri: '/auth/login?state=held',
            headers: ['Accept-Language' => 'fr', 'Cookie' => $cookie],
        );

        self::assertSame('en', $choice($request('clavia_language=en'))->tag);
        self::assertSame('fr', $choice($request('clavia_language=de'))->tag, 'Not offered: the request decides.');
    }

    /**
     * #438: the code page and the page a link opens on take the languages of the request the sign-in was
     * started from, through the passwordless challenge; no other page does, whatever cookie is left behind.
     */
    public function testAPasswordlessChallengeCarriesItsRequestsLanguagesToItsOwnPagesAlone(): void
    {
        $clock = new FrozenClock();
        $loginStates = new InMemoryLoginStateStore($clock);
        $loginStates->put('held', new LoginState('/oauth2/authorize', null, UiLocales::fromString('fr')));
        $passwordless = new InMemoryPasswordlessChallengeStore($clock);
        $client = ClientId::fromString('acme-reports');
        $passwordless->open('link-token', PasswordlessChallenge::forLink('ada@example.com', '/', $client, 'held'), 900);
        $passwordless->open('no-state', PasswordlessChallenge::forLink('ada@example.com', '/', $client, null), 900);
        $choice = new LanguageChoice(
            Languages::of([Language::fromString('en'), Language::fromString('fr')], Language::fromString('en')),
            new HeldRequests(
                $loginStates,
                new InMemoryConsentStateStore($clock),
                new InMemoryMfaChallengeStore($clock),
                $passwordless,
                new InMemoryPushedAuthorizationRequestStore($clock),
                new InMemoryOrganizationRepository(),
            ),
        );
        $english = ['Accept-Language' => 'en'];
        /** @param array<non-empty-string, string> $headers */
        $page = static fn (string $uri, array $headers = []): ServerRequest => new ServerRequest(
            uri: $uri,
            headers: $headers + $english,
        );

        self::assertSame('fr', $choice($page('/auth/passwordless/verify?token=link-token'))->tag);
        $cookie = ['Cookie' => 'clavia_passwordless=link-token'];
        self::assertSame('fr', $choice($page('/auth/passwordless/code', $cookie))->tag);
        // Started from no request, or not this challenge's page: the browser decides.
        self::assertSame('en', $choice($page('/auth/passwordless/verify?token=no-state'))->tag);
        self::assertSame('en', $choice($page('/auth/passwordless/verify?token=unknown'))->tag);
        self::assertSame('en', $choice($page('/auth/passkeys', $cookie))->tag);
    }
}
