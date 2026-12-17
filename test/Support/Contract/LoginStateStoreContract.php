<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Application\Port\LoginStateStore;
use Clavia\Domain\Authentication\LoginState;
use Clavia\Domain\Authentication\OrganizationChoice;
use Clavia\Domain\Authentication\PasskeySetup;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\OAuth2\LoginHint;
use Clavia\Domain\OAuth2\UiLocales;
use PHPUnit\Framework\Attributes\Test;

/**
 * What every {@see LoginStateStore} must do. Expiry is asserted by each implementation's
 * own test: how time passes is not the same for an array and for Redis.
 */
trait LoginStateStoreContract
{
    abstract protected function loginStates(): LoginStateStore;

    #[Test]
    public function whatWasPutIsReadBack(): void
    {
        $this->loginStates()->put('handle-1', new LoginState(
            '/oauth2/authorize?client_id=spa&state=é%20x',
            ClientId::fromString('spa'),
        ));

        $state = $this->loginStates()->get('handle-1');

        self::assertNotNull($state);
        self::assertSame('/oauth2/authorize?client_id=spa&state=é%20x', $state->nextUrl);
        self::assertSame('spa', $state->clientId?->value);
    }

    #[Test]
    public function aStateWithoutAClientKeepsNone(): void
    {
        $this->loginStates()->put('handle-1', new LoginState('/'));

        self::assertNull($this->loginStates()->get('handle-1')?->clientId);
        self::assertSame('/', $this->loginStates()->get('handle-1')?->nextUrl);
    }

    #[Test]
    public function readingDoesNotConsume(): void
    {
        $this->loginStates()->put('handle-1', new LoginState('/a'));

        $this->loginStates()->get('handle-1');

        self::assertNotNull($this->loginStates()->get('handle-1'));
    }

    #[Test]
    public function anUnknownOrEmptyHandleIsNull(): void
    {
        $this->loginStates()->put('handle-1', new LoginState('/a'));

        self::assertNull($this->loginStates()->get('handle-2'));
        self::assertNull($this->loginStates()->get(''));
        self::assertNull($this->loginStates()->get('*'));
    }

    #[Test]
    public function aForgottenHandleIsGoneAndOnlyThatOne(): void
    {
        $this->loginStates()->put('handle-1', new LoginState('/a'));
        $this->loginStates()->put('handle-2', new LoginState('/b'));

        $this->loginStates()->forget('handle-1');
        $this->loginStates()->forget('never-there');
        $this->loginStates()->forget('');

        self::assertNull($this->loginStates()->get('handle-1'));
        self::assertSame('/b', $this->loginStates()->get('handle-2')?->nextUrl);
    }

    /** #219: a page left open past its request still knows which application to send the person back to. */
    #[Test]
    public function theApplicationIsRememberedAfterTheRequestIsForgotten(): void
    {
        $this->loginStates()->put('handle-1', new LoginState('/a', ClientId::fromString('spa')));
        $this->loginStates()->put('handle-2', new LoginState('/b'));

        $this->loginStates()->forget('handle-1');

        self::assertNull($this->loginStates()->get('handle-1'));
        self::assertSame('spa', $this->loginStates()->applicationOf('handle-1')?->value);
        self::assertNull($this->loginStates()->applicationOf('handle-2'), 'A request for no application.');
        self::assertNull($this->loginStates()->applicationOf('never-there'));
        self::assertNull($this->loginStates()->applicationOf(''));
    }

    /** docs/design/translated-sign-in-pages.md §5.2: the pages a held request goes through read them here. */
    #[Test]
    public function theLanguagesTheRequestAskedForAreKept(): void
    {
        $this->loginStates()->put('handle-1', new LoginState('/a', null, UiLocales::fromString('fr-CA fr')));
        $this->loginStates()->put('handle-2', new LoginState('/b'));

        self::assertSame(['fr-CA', 'fr'], $this->loginStates()->get('handle-1')?->uiLocales->tags);
        self::assertSame([], $this->loginStates()->get('handle-2')?->uiLocales->tags);
    }

    /** #297: the login page fills its address field from here, so the hint travels with the request. */
    #[Test]
    public function theAddressTheRequestSuggestedIsKept(): void
    {
        $hint = LoginHint::fromString('ada@example.test');
        $this->loginStates()->put('handle-1', new LoginState('/a', null, null, $hint));
        $this->loginStates()->put('handle-2', new LoginState('/b'));

        self::assertSame('ada@example.test', $this->loginStates()->get('handle-1')?->loginHint?->toString());
        self::assertNull($this->loginStates()->get('handle-2')?->loginHint);
    }

    /** docs/design/passkey-policies.md §5.2: the passkey page's wording comes from the held request. */
    #[Test]
    public function whyARequestWaitsAtThePasskeyPageIsKept(): void
    {
        $this->loginStates()->put('handle-1', new LoginState('/a', passkeySetup: PasskeySetup::Required));
        $this->loginStates()->put('handle-2', new LoginState('/b'));

        self::assertSame(PasskeySetup::Required, $this->loginStates()->get('handle-1')?->passkeySetup);
        self::assertNull($this->loginStates()->get('handle-2')?->passkeySetup);
    }

    /** docs/design/multi-tenancy-organisations.md §5.1: who chooses, and the request the choice is written into. */
    #[Test]
    public function anOrganizationToChooseIsKept(): void
    {
        $person = UserId::fromString('6f1c2d3e-4b5a-4c6d-8e7f-901a2b3c4d5e');
        $this->loginStates()->put(
            'handle-1',
            new LoginState('/a', organizationChoice: new OrganizationChoice($person, 'pushed-1')),
        );
        $this->loginStates()->put('handle-2', new LoginState('/b'));

        $choice = $this->loginStates()->get('handle-1')?->organizationChoice;
        self::assertNotNull($choice);
        self::assertTrue($choice->for->equals($person));
        self::assertSame('pushed-1', $choice->pushedRequest);
        self::assertNull($this->loginStates()->get('handle-2')?->organizationChoice);
    }
}
