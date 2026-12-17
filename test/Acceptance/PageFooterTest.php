<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use ClaviaTest\Support\AcceptanceTestCase;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * Every page's footer (#425): "Secured by Clavia" and the sign-in host, as the design canvas has it.
 * The host is this server's, from the settings, whatever the request says it asked for.
 */
final class PageFooterTest extends AcceptanceTestCase
{
    private const string FOOTER = '<footer class="footer clavia-footer">Secured by '
        . '<span class="wordmark">Clavia</span> '
        . '<span class="footer-host"><span aria-hidden="true">·</span> ' . self::AUTH_HOST . '</span></footer>';

    public function testTheLoginPageNamesTheSignInHost(): void
    {
        $page = $this->page('/auth/login');

        self::assertSame(StatusCodeInterface::STATUS_OK, $page->getStatusCode());
        self::assertStringContainsString(self::FOOTER, (string) $page->getBody());
    }

    public function testAnErrorPageNamesItToo(): void
    {
        $missing = $this->page('/auth/nothing-here');

        self::assertSame(StatusCodeInterface::STATUS_NOT_FOUND, $missing->getStatusCode());
        self::assertStringContainsString(self::FOOTER, (string) $missing->getBody());
    }

    public function testTheHostIsTheSameInEveryLanguage(): void
    {
        $page = $this->page('/auth/login', ['Accept-Language' => 'fr']);

        self::assertSame('fr', $page->getHeaderLine('Content-Language'));
        self::assertStringContainsString(
            'Sécurisé par <span class="wordmark">Clavia</span> <span class="footer-host">'
                . '<span aria-hidden="true">·</span> ' . self::AUTH_HOST . '</span>',
            (string) $page->getBody(),
        );
    }

    public function testTheHostHeaderDoesNotChooseTheHostPrinted(): void
    {
        $page = $this->page('/auth/login', ['Host' => 'auth.attacker.example']);

        $body = (string) $page->getBody();
        self::assertStringContainsString(self::FOOTER, $body);
        self::assertStringNotContainsString('attacker.example', $body);
    }

    /** @param array<non-empty-string, string> $headers */
    private function page(string $path, array $headers = []): ResponseInterface
    {
        return $this->request(RequestMethodInterface::METHOD_GET, $path, $headers + ['Accept' => 'text/html']);
    }
}
