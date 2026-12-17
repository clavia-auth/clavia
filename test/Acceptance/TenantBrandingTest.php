<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Adapter\Secondary\Persistence\PhpDb\PhpDbTenantRepository;
use Clavia\Domain\Audit\AuditEventType;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\TestImages;
use ClaviaTest\Support\TestStorage;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * A tenant's look on its sign-in pages (#515, docs/design/multi-tenancy-organisations.md §2, *Branding*, §5.2): a
 * display name, an accent colour, page backgrounds and a logo, set through its Management API, served from its
 * sign-in origin, worn by every page of the tenant, and given way to by an application's own look value by value.
 */
final class TenantBrandingTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->publicClient();
        $this->adminToken();
    }

    public function testATenantThatSetNothingWearsClaviasLook(): void
    {
        self::assertSame([
            'display_name' => null,
            'accent_color' => null,
            'page_background' => ['light' => null, 'dark' => null],
            'logo_version' => null,
            'css_version' => null,
        ], self::document($this->branding()));
        $page = (string) $this->page('/auth/login')->getBody();

        self::assertStringNotContainsString('/auth/branding/', html_entity_decode($page));
        self::assertStringNotContainsString('brand-name', $page);
        foreach (['/auth/branding/tenant.css', '/auth/branding/tenant-logo'] as $file) {
            self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $this->get($file)->getStatusCode(), $file);
        }
    }

    public function testTheValuesAreSetKeptAndCleared(): void
    {
        $set = $this->update([
            'display_name' => 'Acme <Corp>',
            'accent_color' => '#0F766E',
            'page_background' => ['light' => '#F7F4EE', 'dark' => '#101a14'],
        ]);

        self::assertSame(StatusCodeInterface::STATUS_OK, $set->getStatusCode(), (string) $set->getBody());
        self::assertSame([
            'display_name' => 'Acme <Corp>',
            'accent_color' => '#0f766e',
            'page_background' => ['light' => '#f7f4ee', 'dark' => '#101a14'],
            'logo_version' => null,
            'css_version' => null,
        ], self::document($set));

        // A member left out is kept; a null one is cleared.
        $cleared = self::document($this->update(['accent_color' => null, 'page_background' => ['dark' => null]]));
        self::assertSame('Acme <Corp>', $cleared['display_name']);
        self::assertNull($cleared['accent_color']);
        self::assertSame(['light' => '#f7f4ee', 'dark' => null], $cleared['page_background']);
        self::assertSame($cleared, self::document($this->branding()));
    }

    /** A page background is refused unless the pages' text keeps 4.5:1 on it, in its own scheme. */
    public function testAValueTheDomainRefusesIsPointedAt(): void
    {
        $cases = [
            '/page_background/light' => ['page_background' => ['light' => '#333333']],
            '/page_background/dark' => ['page_background' => ['dark' => '#f7f4ee']],
            '/accent_color' => ['accent_color' => '#0f766e; } body { display: none'],
            '/display_name' => ['display_name' => "Acme\nCorp"],
        ];
        foreach ($cases as $pointer => $changes) {
            $refused = $this->update($changes);

            self::assertContains(
                $refused->getStatusCode(),
                [StatusCodeInterface::STATUS_BAD_REQUEST, StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY],
                $pointer,
            );
            if ($refused->getStatusCode() === StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY) {
                self::assertSame($pointer, self::document($refused)['errors'][0]['pointer'] ?? null, $pointer);
            }
        }
        $unreadable = $this->update($cases['/page_background/light']);
        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $unreadable->getStatusCode());
        self::assertSame(
            ['light' => null, 'dark' => null],
            self::document($this->branding())['page_background'],
            'Nothing was saved.',
        );
    }

    public function testTheLogoIsSetReadAndRemoved(): void
    {
        $image = TestImages::png(96, 48);

        self::assertSame(StatusCodeInterface::STATUS_NO_CONTENT, $this->putLogo($image)->getStatusCode());
        $version = self::document($this->branding())['logo_version'];
        self::assertIsString($version);
        $read = $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/branding/logo');
        self::assertSame('image/png', $read->getHeaderLine('Content-Type'));
        self::assertSame($image, (string) $read->getBody());
        $served = $this->get('/auth/branding/tenant-logo', ['v' => $version]);
        self::assertSame($image, (string) $served->getBody());
        self::assertSame('nosniff', $served->getHeaderLine('X-Content-Type-Options'));
        self::assertSame("default-src 'none'; sandbox", $served->getHeaderLine('Content-Security-Policy'));

        self::assertSame(
            StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
            $this->putLogo(TestImages::svg(), 'image/png')->getStatusCode(),
            'Never SVG, whatever it says it is.',
        );
        self::assertSame(StatusCodeInterface::STATUS_NO_CONTENT, $this->removeLogo()->getStatusCode());
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $this->removeLogo()->getStatusCode());
        self::assertNull(self::document($this->branding())['logo_version']);
    }

    public function testEveryPageOfTheTenantWearsItsLook(): void
    {
        $this->update([
            'display_name' => 'Acme <Corp>',
            'accent_color' => '#0f766e',
            'page_background' => ['light' => '#f7f4ee'],
        ]);
        $this->putLogo(TestImages::png(96, 48));
        $version = self::document($this->branding())['logo_version'];
        self::assertIsString($version);

        // A sign-in page, an account page, and an error page: every page of the tenant.
        foreach (['/auth/login', '/auth/password/forgot', '/oauth2/authorize?client_id=nobody'] as $path) {
            $response = $this->page($path);
            self::assertStringStartsWith('text/html', $response->getHeaderLine('Content-Type'), $path);
            $page = html_entity_decode((string) $response->getBody());

            self::assertMatchesRegularExpression(
                '#<link rel="stylesheet" href="/auth/branding/tenant\.css\?v=[0-9a-f]{16}">#',
                $page,
                $path,
            );
            self::assertStringContainsString(
                '<img class="brand-logo" src="/auth/branding/tenant-logo?v=' . $version . '" alt="">',
                $page,
                $path,
            );
        }
        $login = (string) $this->page('/auth/login')->getBody();
        self::assertStringContainsString('<p class="brand-name">Acme &lt;Corp&gt;</p>', $login);

        $style = $this->get('/auth/branding/tenant.css');
        self::assertSame('text/css; charset=utf-8', $style->getHeaderLine('Content-Type'));
        self::assertSame(
            "@layer clavia-branding {\n  :root {\n    --accent: #0f766e;\n"
            . "    --accent-hover: color-mix(in srgb, #0f766e 85%, #000);\n"
            . "    --accent-text: #ffffff;\n    --accent-link: light-dark(#0f766e, #8fd9b3);\n"
            . "    --link: var(--accent-link);\n    --ground: light-dark(#f7f4ee, #0d1411);\n  }\n}\n",
            (string) $style->getBody(),
        );
    }

    /**
     * The application's look wins value by value: its colour and logo over the tenant's, its name in the heading;
     * the tenant's background, which the application cannot set, stays.
     */
    public function testTheApplicationsLookStillWinsWhereItIsSet(): void
    {
        $this->update([
            'display_name' => 'Acme',
            'accent_color' => '#1f2a44',
            'page_background' => ['light' => '#f7f4ee'],
        ]);
        $this->putLogo(TestImages::png(96, 48));
        $this->api(RequestMethodInterface::METHOD_PATCH, '/api/v1/clients/' . self::TEST_CLIENT_ID, [
            'accent_color' => '#0f766e',
            'name' => 'Acme Reports',
        ]);
        $this->api(
            RequestMethodInterface::METHOD_PUT,
            '/api/v1/clients/' . self::TEST_CLIENT_ID . '/logo',
            headers: ['Content-Type' => 'image/png'],
            rawBody: TestImages::png(64, 64),
        );

        $page = html_entity_decode((string) $this->loginPage()->getBody());

        $tenant = strpos($page, '/auth/branding/tenant.css?v=');
        $application = strpos($page, '/auth/branding/' . self::TEST_CLIENT_ID . '/style.css?v=0f766e');
        self::assertNotFalse($tenant);
        self::assertNotFalse($application);
        self::assertLessThan($application, $tenant, "The application's stylesheet comes last, so it wins.");
        self::assertStringContainsString('src="/auth/branding/' . self::TEST_CLIENT_ID . '/logo?v=', $page);
        self::assertStringNotContainsString('tenant-logo', $page);
        self::assertStringContainsString('<h1>Sign in to Acme Reports</h1>', $page);
        self::assertStringNotContainsString('brand-name', $page);
    }

    /**
     * An application that sets no colour and no logo wears the tenant's; its name, which it always has, is still
     * the one the page says, in its heading.
     */
    public function testAnApplicationWithoutAColourOrALogoWearsTheTenants(): void
    {
        $this->update(['display_name' => 'Acme', 'accent_color' => '#0f766e']);
        $this->putLogo(TestImages::png());

        $page = html_entity_decode((string) $this->loginPage()->getBody());

        self::assertStringContainsString('/auth/branding/tenant.css?v=', $page);
        self::assertStringContainsString('/auth/branding/tenant-logo?v=', $page);
        self::assertStringNotContainsString('/style.css', $page);
        self::assertStringContainsString('<h1>Sign in to Test public client</h1>', $page);
        self::assertStringNotContainsString('brand-name', $page);
    }

    /**
     * The tenant's name is never put in a heading: the heading speaks of the application asking, and one without a
     * name keeps the page's own, with the tenant's name above it.
     */
    public function testTheTenantsNameIsSaidAboveTheHeadingNeverInIt(): void
    {
        $this->update(['display_name' => 'Acme']);
        $this->api(RequestMethodInterface::METHOD_PATCH, '/api/v1/clients/' . self::TEST_CLIENT_ID, ['name' => '']);

        $page = (string) $this->loginPage()->getBody();

        self::assertStringContainsString('<p class="brand-name">Acme</p>', $page);
        self::assertStringNotContainsString('Sign in to Acme', $page);
    }

    public function testATenantsLookReachesNoOtherTenant(): void
    {
        $this->update(['display_name' => 'Clavia Inc', 'accent_color' => '#0f766e']);
        $this->putLogo(TestImages::png());
        $tenant = Tenant::create(
            TenantSlug::fromString('acme'),
            TenantName::fromString('Acme'),
            new FrozenClock(),
            new SeededRandomSource(515),
        );
        new PhpDbTenantRepository(TestStorage::database())->add($tenant);

        $page = (string) $this->request(
            RequestMethodInterface::METHOD_GET,
            '/auth/login',
            ['Accept' => 'text/html'],
            'auth.acme.clavia.test',
        )->getBody();

        self::assertStringNotContainsString('branding', html_entity_decode($page));
        self::assertStringNotContainsString('Clavia Inc', $page);
        foreach (['/auth/branding/tenant.css', '/auth/branding/tenant-logo'] as $path) {
            $file = $this->request(RequestMethodInterface::METHOD_GET, $path, [], 'auth.acme.clavia.test');
            self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $file->getStatusCode(), $path);
        }
    }

    public function testEachChangeIsAuditedByItsFieldsNeverItsValues(): void
    {
        $this->update(['display_name' => 'Acme', 'accent_color' => '#0f766e']);
        $this->update(['display_name' => 'Acme', 'accent_color' => '#0f766e']);
        $this->update(['page_background' => ['light' => '#f7f4ee']]);
        $this->putLogo(TestImages::png());
        $this->removeLogo();

        $details = array_column(TestStorage::database()->fetchAll(
            'SELECT details::text AS details FROM audit_events WHERE type = :type ORDER BY occurred_at, id',
            ['type' => AuditEventType::BrandingUpdated->value],
        ), 'details');

        self::assertCount(4, $details, 'Changing nothing records nothing.');
        self::assertStringContainsString('"display_name", "accent_color"', (string) $details[0]);
        self::assertStringNotContainsString('0f766e', (string) $details[0]);
        self::assertStringContainsString('"page_background"', (string) $details[1]);
        self::assertStringContainsString('"logo"', (string) $details[2]);
        self::assertStringContainsString('"logo"', (string) $details[3]);
    }

    private function branding(): ResponseInterface
    {
        return $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/branding');
    }

    /** @param array<string, mixed> $changes */
    private function update(array $changes): ResponseInterface
    {
        return $this->api(RequestMethodInterface::METHOD_PATCH, '/api/v1/branding', $changes);
    }

    private function putLogo(string $bytes, string $type = 'image/png'): ResponseInterface
    {
        return $this->api(
            RequestMethodInterface::METHOD_PUT,
            '/api/v1/branding/logo',
            headers: ['Content-Type' => $type],
            rawBody: $bytes,
        );
    }

    private function removeLogo(): ResponseInterface
    {
        return $this->api(RequestMethodInterface::METHOD_DELETE, '/api/v1/branding/logo');
    }

    private function page(string $path): ResponseInterface
    {
        return $this->request(RequestMethodInterface::METHOD_GET, $path, ['Accept' => 'text/html']);
    }

    /** The login page an authorization request for the application sends the browser to. */
    private function loginPage(): ResponseInterface
    {
        $asked = $this->get('/oauth2/authorize', $this->authorizeParams($this->makePkcePair()[1]));
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $asked->getStatusCode(), (string) $asked->getBody());

        return $this->page($asked->getHeaderLine('Location'));
    }
}
