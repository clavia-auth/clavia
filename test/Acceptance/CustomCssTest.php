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
use ClaviaTest\Support\TestStorage;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * A tenant's own stylesheet (#517, docs/design/multi-tenancy-organisations.md §2, *Custom CSS*, §5.3, §7 rules 1 and
 * 2): held to the allowlist, kept as written out from its parse, served in its own cascade layer after the one that
 * keeps the notices visible, linked last by every page of the tenant.
 */
final class CustomCssTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->adminToken();
    }

    public function testAStylesheetIsKeptAsWrittenOutAndServedInItsLayer(): void
    {
        $set = $this->put("/* Squarer. */\n.clavia-card { border-radius: 4px }");

        self::assertSame(StatusCodeInterface::STATUS_OK, $set->getStatusCode(), (string) $set->getBody());
        $kept = self::document($set);
        self::assertIsString($kept['css']);
        self::assertStringContainsString('border-radius: 4px;', $kept['css']);
        self::assertStringNotContainsString('Squarer', $kept['css'], 'Written out from the parse: no comment.');
        self::assertSame($kept, self::document($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/branding/css')));
        $branding = self::document($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/branding'));
        self::assertSame($kept['version'], $branding['css_version']);

        $served = $this->get('/auth/branding/tenant-custom.css', ['v' => (string) $kept['version']]);
        self::assertSame('text/css; charset=utf-8', $served->getHeaderLine('Content-Type'));
        self::assertSame("@layer tenant {\n" . $kept['css'] . "\n}\n", (string) $served->getBody());

        $page = html_entity_decode((string) $this->request(
            RequestMethodInterface::METHOD_GET,
            '/auth/login',
            ['Accept' => 'text/html'],
        )->getBody());
        self::assertStringContainsString(
            '<link rel="stylesheet" href="/auth/branding/tenant-custom.css?v=' . (string) $kept['version'] . '">',
            $page,
        );
        self::assertGreaterThan(
            (int) strpos($page, '/auth/static/auth.css'),
            (int) strpos($page, '/auth/branding/tenant-custom.css'),
            'Linked after Clavia\'s.',
        );
    }

    public function testEachRefusalIsPointedAtItsLine(): void
    {
        $refused = $this->put(
            ".clavia-card {\n  background: url(https://evil.example/x.png);\n  color: red !important;\n}",
        );

        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $refused->getStatusCode());
        $errors = self::document($refused)['errors'];
        self::assertIsArray($errors);
        self::assertSame([['/css', 2], ['/css', 3]], array_map(
            static fn (mixed $error): array => is_array($error)
                ? [$error['pointer'] ?? null, $error['line'] ?? null]
                : [],
            $errors,
        ));
        self::assertStringNotContainsString('evil', (string) $refused->getBody());
        self::assertSame(
            StatusCodeInterface::STATUS_NOT_FOUND,
            $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/branding/css')->getStatusCode(),
            'Nothing was kept.',
        );
    }

    /**
     * §8, *Custom CSS*'s done-when: a stylesheet that tries to hide the notices is taken (it loads nothing), and
     * cannot.
     * Its rules are normal declarations of the last layer; Clavia's `clavia-protected` layer, declared before it,
     * holds the notices' with `!important`, and for important declarations the earlier layer wins (CSS Cascade 5
     * §6.4), over normal ones in any layer.
     */
    public function testAStylesheetThatTriesToHideTheNoticesCannot(): void
    {
        $set = $this->put('.notice, .notice-text, .notice p { display: none; visibility: hidden; opacity: 0 }');
        self::assertSame(StatusCodeInterface::STATUS_OK, $set->getStatusCode());
        self::assertSame(
            StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
            $this->put('.notice { display: none !important }')->getStatusCode(),
        );

        $css = (string) file_get_contents(dirname(__DIR__, 2) . '/public/auth/static/auth.css');
        self::assertMatchesRegularExpression('/^@layer clavia, clavia-branding, clavia-protected, tenant;$/m', $css);
        $protected = substr($css, (int) strpos($css, '@layer clavia-protected {'));
        foreach (['display: flex', 'visibility: visible', 'opacity: 1'] as $declaration) {
            self::assertStringContainsString($declaration . ' !important;', $protected);
        }
        self::assertStringNotContainsString('var(--', $protected, 'No colour a tenant can set.');
        self::assertStringStartsWith(
            '@layer tenant {',
            (string) $this->get('/auth/branding/tenant-custom.css')->getBody(),
        );
    }

    /** Stronger than any layer: a page carrying a notice is served without the tenant's stylesheet at all. */
    public function testAPageCarryingANoticeLinksNoStylesheetOfTheTenants(): void
    {
        $this->put('.clavia-card { border-radius: 4px }');

        $refused = (string) $this->request(
            RequestMethodInterface::METHOD_GET,
            '/oauth2/authorize?client_id=nobody',
            ['Accept' => 'text/html'],
        )->getBody();
        $login = (string) $this->request(
            RequestMethodInterface::METHOD_GET,
            '/auth/login',
            ['Accept' => 'text/html'],
        )->getBody();

        self::assertStringContainsString('data-clavia-notice', $refused);
        self::assertStringNotContainsString('tenant-custom.css', html_entity_decode($refused));
        self::assertStringContainsString('tenant-custom.css', html_entity_decode($login), 'Where there is none.');
    }

    public function testRemovingItAndTheTrail(): void
    {
        $this->put('.clavia-card { border-radius: 4px }');
        $this->put('.clavia-card { border-radius: 4px }');

        self::assertSame(
            StatusCodeInterface::STATUS_NO_CONTENT,
            $this->api(RequestMethodInterface::METHOD_DELETE, '/api/v1/branding/css')->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_NOT_FOUND,
            $this->api(RequestMethodInterface::METHOD_DELETE, '/api/v1/branding/css')->getStatusCode(),
        );
        $served = $this->get('/auth/branding/tenant-custom.css');
        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $served->getStatusCode());
        $details = array_column(TestStorage::database()->fetchAll(
            'SELECT details::text AS details FROM audit_events WHERE type = :type ORDER BY occurred_at, id',
            ['type' => AuditEventType::BrandingUpdated->value],
        ), 'details');
        self::assertCount(2, $details, 'Set once, the same again changing nothing, then removed.');
        self::assertStringContainsString('"css"', (string) $details[0]);
    }

    private function put(string $css): ResponseInterface
    {
        return $this->api(RequestMethodInterface::METHOD_PUT, '/api/v1/branding/css', ['css' => $css]);
    }
}
