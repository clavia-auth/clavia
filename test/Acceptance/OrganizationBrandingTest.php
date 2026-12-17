<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Domain\Audit\AuditEventType;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\TestImages;
use ClaviaTest\Support\TestStorage;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * An organisation's look (#516, docs/design/multi-tenancy-organisations.md §2, *Branding*): its colours and logo, set
 * through the Management API, worn by the pages of a request that names it, over the application's and the tenant's,
 * value by value; its name is its display name.
 */
final class OrganizationBrandingTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

    private string $initech;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->publicClient();
        $this->adminToken();
        $created = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/organizations', [
            'name' => 'initech',
            'display_name' => 'Initech <EU>',
        ]);
        $id = self::document($created)['id'];
        self::assertIsString($id);
        $this->initech = $id;
        $this->api(RequestMethodInterface::METHOD_PATCH, '/api/v1/clients/' . self::TEST_CLIENT_ID, [
            'organization_usage' => 'allow',
        ]);
    }

    public function testAnOrganisationsLookIsSetReadAndCleared(): void
    {
        self::assertSame([
            'display_name' => 'Initech <EU>',
            'accent_color' => null,
            'page_background' => ['light' => null, 'dark' => null],
            'logo_version' => null,
        ], self::document($this->branding()));

        $set = $this->update(['accent_color' => '#1F2A44', 'page_background' => ['dark' => '#101a14']]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $set->getStatusCode(), (string) $set->getBody());
        self::assertSame('#1f2a44', self::document($set)['accent_color']);
        self::assertSame(['light' => null, 'dark' => '#101a14'], self::document($set)['page_background']);

        $refused = $this->update(['page_background' => ['light' => '#333333']]);
        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $refused->getStatusCode());
        self::assertSame('/page_background/light', self::document($refused)['errors'][0]['pointer'] ?? null);
        $named = $this->update(['display_name' => 'Initech']);
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $named->getStatusCode(), 'Its name is its own.');

        self::assertNull(self::document($this->update(['accent_color' => null]))['accent_color']);
    }

    public function testTheLogoIsSetReadAndRemoved(): void
    {
        $image = TestImages::png(96, 48);

        self::assertSame(StatusCodeInterface::STATUS_NO_CONTENT, $this->putLogo($image)->getStatusCode());
        $version = self::document($this->branding())['logo_version'];
        self::assertIsString($version);
        $read = $this->api(RequestMethodInterface::METHOD_GET, $this->path('/logo'));
        self::assertSame($image, (string) $read->getBody());
        $served = $this->get('/auth/branding/organizations/' . $this->initech . '/logo', ['v' => $version]);
        self::assertSame($image, (string) $served->getBody());
        self::assertSame("default-src 'none'; sandbox", $served->getHeaderLine('Content-Security-Policy'));

        self::assertSame(StatusCodeInterface::STATUS_NO_CONTENT, $this->removeLogo()->getStatusCode());
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $this->removeLogo()->getStatusCode());
    }

    public function testAnOrganisationThatDoesNotExistHasNoLook(): void
    {
        $nobody = '/api/v1/organizations/org_NOBODYAAAAAAAAAA/branding';

        $read = $this->api(RequestMethodInterface::METHOD_GET, $nobody);
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $read->getStatusCode());
        self::assertSame(
            StatusCodeInterface::STATUS_NOT_FOUND,
            $this->api(RequestMethodInterface::METHOD_PATCH, $nobody, ['accent_color' => '#1f2a44'])->getStatusCode(),
        );
        $logo = $this->api(
            RequestMethodInterface::METHOD_PUT,
            $nobody . '/logo',
            headers: ['Content-Type' => 'image/png'],
            rawBody: TestImages::png(),
        );
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $logo->getStatusCode());
    }

    public function testAnOrganisationDeletedTakesItsLookAlong(): void
    {
        $this->update(['accent_color' => '#1f2a44']);
        $this->putLogo(TestImages::png());

        $this->api(RequestMethodInterface::METHOD_DELETE, '/api/v1/organizations/' . $this->initech);

        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $this->branding()->getStatusCode());
        self::assertSame(
            StatusCodeInterface::STATUS_NOT_FOUND,
            $this->get('/auth/branding/organizations/' . $this->initech . '/style.css')->getStatusCode(),
        );
    }

    /**
     * The fall-back of §2, value by value: the organisation's colours over the application's over the tenant's, the
     * first stylesheet the tenant's and the last the organisation's; the organisation's logo over the others; its name
     * above the heading, which still names the application.
     */
    public function testThePagesOfARequestForTheOrganisationWearItsLookOverTheOthers(): void
    {
        $this->api(RequestMethodInterface::METHOD_PATCH, '/api/v1/branding', [
            'display_name' => 'Acme',
            'page_background' => ['light' => '#f7f4ee'],
        ]);
        $this->api(RequestMethodInterface::METHOD_PATCH, '/api/v1/clients/' . self::TEST_CLIENT_ID, [
            'accent_color' => '#0f766e',
        ]);
        $this->update(['accent_color' => '#1f2a44']);
        $this->putLogo(TestImages::png(96, 48));

        foreach (['initech', $this->initech] as $named) {
            $page = html_entity_decode((string) $this->loginPage(['organization' => $named])->getBody());

            $tenant = strpos($page, '/auth/branding/tenant.css?v=');
            $application = strpos($page, '/auth/branding/' . self::TEST_CLIENT_ID . '/style.css?v=0f766e');
            $organization = strpos($page, '/auth/branding/organizations/' . $this->initech . '/style.css?v=');
            self::assertNotFalse($tenant, $named);
            self::assertNotFalse($application, $named);
            self::assertNotFalse($organization, $named);
            self::assertTrue($tenant < $application && $application < $organization, 'In the order they win.');
            self::assertStringContainsString(
                'src="/auth/branding/organizations/' . $this->initech . '/logo?v=',
                $page,
            );
            self::assertStringContainsString('<p class="brand-name">Initech <EU></p>', $page);
            self::assertStringContainsString('<h1>Sign in to Test public client</h1>', $page);
        }

        $style = (string) $this->get('/auth/branding/organizations/' . $this->initech . '/style.css')->getBody();
        self::assertStringContainsString('--accent: #1f2a44;', $style);
        self::assertStringNotContainsString('--ground', $style, 'It set no background: the tenant\'s stays.');
    }

    /** A value the organisation does not set is the next level's: its logo alone leaves every colour as it was. */
    public function testAnOrganisationWithALogoAloneLeavesTheColoursToTheOthers(): void
    {
        $this->api(RequestMethodInterface::METHOD_PATCH, '/api/v1/branding', ['accent_color' => '#0f766e']);
        $this->putLogo(TestImages::png());

        $page = html_entity_decode((string) $this->loginPage(['organization' => 'initech'])->getBody());

        self::assertStringContainsString('/auth/branding/tenant.css?v=', $page);
        self::assertStringNotContainsString('/organizations/' . $this->initech . '/style.css', $page);
        self::assertStringContainsString('/organizations/' . $this->initech . '/logo?v=', $page);
    }

    /** Before the organisation is known, the tenant's and the application's look alone. */
    public function testARequestNamingNoOrganisationWearsNone(): void
    {
        $this->update(['accent_color' => '#1f2a44']);
        $this->putLogo(TestImages::png());

        $page = (string) $this->loginPage()->getBody();

        self::assertStringNotContainsString('organizations', html_entity_decode($page));
        self::assertStringNotContainsString('Initech', $page);
    }

    public function testEachChangeIsAuditedAgainstTheOrganisation(): void
    {
        $this->update(['accent_color' => '#1f2a44']);
        $this->putLogo(TestImages::png());

        $rows = TestStorage::database()->fetchAll(
            'SELECT target_type, target_id, details::text AS details FROM audit_events WHERE type = :type'
            . ' ORDER BY occurred_at, id',
            ['type' => AuditEventType::BrandingUpdated->value],
        );

        self::assertCount(2, $rows);
        self::assertSame(['organization', $this->initech], [$rows[0]['target_type'], $rows[0]['target_id']]);
        self::assertStringContainsString('"accent_color"', (string) $rows[0]['details']);
        self::assertStringContainsString('"logo"', (string) $rows[1]['details']);
    }

    private function path(string $rest = ''): string
    {
        return '/api/v1/organizations/' . $this->initech . '/branding' . $rest;
    }

    private function branding(): ResponseInterface
    {
        return $this->api(RequestMethodInterface::METHOD_GET, $this->path());
    }

    /** @param array<string, mixed> $changes */
    private function update(array $changes): ResponseInterface
    {
        return $this->api(RequestMethodInterface::METHOD_PATCH, $this->path(), $changes);
    }

    private function putLogo(string $bytes): ResponseInterface
    {
        return $this->api(
            RequestMethodInterface::METHOD_PUT,
            $this->path('/logo'),
            headers: ['Content-Type' => 'image/png'],
            rawBody: $bytes,
        );
    }

    private function removeLogo(): ResponseInterface
    {
        return $this->api(RequestMethodInterface::METHOD_DELETE, $this->path('/logo'));
    }

    /**
     * The login page an authorization request for the application sends the browser to.
     *
     * @param array<string, string> $overrides
     */
    private function loginPage(array $overrides = []): ResponseInterface
    {
        $asked = $this->get('/oauth2/authorize', $this->authorizeParams($this->makePkcePair()[1], $overrides));
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $asked->getStatusCode(), (string) $asked->getBody());

        return $this->request(
            RequestMethodInterface::METHOD_GET,
            $asked->getHeaderLine('Location'),
            ['Accept' => 'text/html'],
        );
    }
}
