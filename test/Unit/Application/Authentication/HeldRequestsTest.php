<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Authentication;

use Clavia\Application\Authentication\HeldRequests;
use Clavia\Domain\Authentication\LoginState;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Consent\PendingConsent;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\OAuth2\PushedAuthorizationRequest;
use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationMetadata;
use Clavia\Domain\Organization\OrganizationName;
use Clavia\Domain\Shared\ScopeSet;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryConsentStateStore;
use ClaviaTest\Support\Fake\InMemoryLoginStateStore;
use ClaviaTest\Support\Fake\InMemoryMfaChallengeStore;
use ClaviaTest\Support\Fake\InMemoryOrganizationRepository;
use ClaviaTest\Support\Fake\InMemoryPasswordlessChallengeStore;
use ClaviaTest\Support\Fake\InMemoryPushedAuthorizationRequestStore;
use DateTimeImmutable;
use PHPUnit\Framework\TestCase;

/**
 * The organisation a held request names (docs/design/multi-tenancy-organisations.md §2, *Branding*: "the
 * organisation's [look] from the page that names it"): read where the request is, by id or by name.
 */
final class HeldRequestsTest extends TestCase
{
    private const string PUSHED = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    private InMemoryLoginStateStore $loginStates;
    private InMemoryConsentStateStore $consents;
    private InMemoryPushedAuthorizationRequestStore $pushed;
    private HeldRequests $held;
    private OrganizationId $initech;

    #[\Override]
    protected function setUp(): void
    {
        $clock = new FrozenClock();
        $this->loginStates = new InMemoryLoginStateStore($clock);
        $this->consents = new InMemoryConsentStateStore($clock);
        $this->pushed = new InMemoryPushedAuthorizationRequestStore($clock);
        $organizations = new InMemoryOrganizationRepository();
        $this->initech = OrganizationId::fromString('org_INITECHAAAAAAAAA');
        $organizations->save(Organization::define(
            $this->initech,
            OrganizationName::fromString('initech'),
            'Initech',
            OrganizationMetadata::empty(),
            new DateTimeImmutable('2026-03-09T10:00:00Z'),
        ));
        $this->held = new HeldRequests(
            $this->loginStates,
            $this->consents,
            new InMemoryMfaChallengeStore($clock),
            new InMemoryPasswordlessChallengeStore($clock),
            $this->pushed,
            $organizations,
        );
    }

    public function testARequestResumingByItsParametersNamesItsOrganisationByIdOrName(): void
    {
        foreach (['initech', 'org_INITECHAAAAAAAAA'] as $named) {
            $this->loginStates->put('held', new LoginState(
                '/oauth2/authorize?client_id=app&organization=' . rawurlencode($named),
                ClientId::fromString('app'),
            ));

            self::assertTrue($this->initech->equals(
                ($this->held)('held', null)->organization ?? OrganizationId::fromString('org_NOBODYAAAAAAAAAA'),
            ), $named);
        }
    }

    public function testAPushedRequestNamesItsOrganisationInItsParameters(): void
    {
        $this->pushed->push(self::PUSHED, new PushedAuthorizationRequest(
            ClientId::fromString('app'),
            [['client_id', 'app'], ['organization', 'initech']],
        ), 60);
        $this->loginStates->put('held', new LoginState(
            '/oauth2/authorize?client_id=app&request_uri='
                . rawurlencode(PushedAuthorizationRequest::uriFor(self::PUSHED)),
            ClientId::fromString('app'),
        ));

        self::assertTrue($this->initech->equals(
            ($this->held)('held', null)->organization ?? OrganizationId::fromString('org_NOBODYAAAAAAAAAA'),
        ));
    }

    public function testAPendingConsentNamesTheOrganisationItRecorded(): void
    {
        $this->consents->park('consent', new PendingConsent(
            '/oauth2/authorize',
            'https://app.example/cb',
            null,
            UserId::fromString('00000000-0000-4000-8000-000000000001'),
            ClientId::fromString('app'),
            ScopeSet::empty(),
            null,
            organizationId: $this->initech,
        ));

        self::assertTrue($this->initech->equals(
            ($this->held)('consent', null)->organization ?? OrganizationId::fromString('org_NOBODYAAAAAAAAAA'),
        ));
    }

    public function testNoOrganisationOneUnknownOrAPushedRequestGoneNamesNone(): void
    {
        $cases = [
            'none named' => '/oauth2/authorize?client_id=app',
            'unknown' => '/oauth2/authorize?client_id=app&organization=globex',
            'not a name' => '/oauth2/authorize?client_id=app&organization=Not%20One',
            'pushed, gone' => '/oauth2/authorize?client_id=app&request_uri='
                . rawurlencode(PushedAuthorizationRequest::uriFor(self::PUSHED)),
        ];
        foreach ($cases as $case => $nextUrl) {
            $this->loginStates->put('held', new LoginState($nextUrl, ClientId::fromString('app')));

            self::assertNull(($this->held)('held', null)->organization, $case);
        }
    }
}
