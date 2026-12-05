<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientRepository;
use Clavia\Domain\Client\ClientType;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\Client\ResponseType;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Shared\Url;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\LoginFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use DateTimeImmutable;
use Fig\Http\Message\StatusCodeInterface;

/**
 * A native application's loopback redirect (RFC 8252 §7.3): registered on `127.0.0.1` without a
 * port, it receives its code on the port it picked when it ran, and on that one only.
 */
final class LoopbackRedirectTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use LoginFixtures;

    private const string NATIVE = 'native-app';

    private const string REGISTERED = 'http://127.0.0.1/callback';

    private const string CHOSEN = 'http://127.0.0.1:53211/callback';

    public function testACodeFlowOnAPortTheApplicationChose(): void
    {
        $this->nativeClient(ClientType::Public);
        $this->user();
        [$verifier, $challenge] = $this->makePkcePair();
        $parameters = $this->authorizeParams(
            $challenge,
            ['client_id' => self::NATIVE, 'redirect_uri' => self::CHOSEN],
        );

        // Not signed in: the login page, whose forms may end at the loopback on any port.
        $login = $this->get('/oauth2/authorize', $parameters);
        self::assertStringStartsWith('/auth/login?state=', $login->getHeaderLine('Location'));
        $page = $this->get($login->getHeaderLine('Location'));
        self::assertStringContainsString('http://127.0.0.1:*', $page->getHeaderLine('Content-Security-Policy'));
        parse_str((string) parse_url($login->getHeaderLine('Location'), PHP_URL_QUERY), $query);
        $this->submitLogin(state: (string) ($query['state'] ?? ''));

        $answered = $this->get('/oauth2/authorize', $parameters);

        self::assertStringStartsWith(self::CHOSEN . '?', $answered->getHeaderLine('Location'));
        $code = $this->extractCode($answered);
        $tokens = $this->post('/oauth2/token', $this->tokenRequest($code, $verifier, [
            'client_id' => self::NATIVE,
            'redirect_uri' => self::CHOSEN,
        ]));
        self::assertSame(StatusCodeInterface::STATUS_OK, $tokens->getStatusCode(), (string) $tokens->getBody());
    }

    public function testTheCodeIsBoundToThePortItWasIssuedFor(): void
    {
        $this->nativeClient(ClientType::Public);
        $this->user();
        $this->submitLogin();
        [$verifier, $challenge] = $this->makePkcePair();
        $code = $this->authorizeAndGetCode($challenge, ['client_id' => self::NATIVE, 'redirect_uri' => self::CHOSEN]);

        $refused = $this->post('/oauth2/token', $this->tokenRequest($code, $verifier, [
            'client_id' => self::NATIVE,
            'redirect_uri' => 'http://127.0.0.1:1234/callback',
        ]));

        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $refused->getStatusCode());
        self::assertSame('invalid_grant', self::json($refused)['error'] ?? null);
    }

    public function testAnotherPathOrAConfidentialClientIsRefusedOutright(): void
    {
        $this->nativeClient(ClientType::Public);
        [, $challenge] = $this->makePkcePair();
        $otherPath = $this->get('/oauth2/authorize', $this->authorizeParams($challenge, [
            'client_id' => self::NATIVE,
            'redirect_uri' => 'http://127.0.0.1:53211/elsewhere',
        ]));
        // Never redirected: the redirect URI is not the client's.
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $otherPath->getStatusCode());

        $this->nativeClient(ClientType::Confidential, 'server-app');
        $confidential = $this->get('/oauth2/authorize', $this->authorizeParams($challenge, [
            'client_id' => 'server-app',
            'redirect_uri' => self::CHOSEN,
        ]));
        self::assertSame(StatusCodeInterface::STATUS_BAD_REQUEST, $confidential->getStatusCode());
    }

    private function nativeClient(ClientType $type, string $id = self::NATIVE): void
    {
        $confidential = $type === ClientType::Confidential;
        $this->container()->get(ClientRepository::class)->save(Client::register(
            ClientId::fromString($id),
            'Native app',
            $type,
            $confidential ? ClientAuthMethod::ClientSecretBasic : ClientAuthMethod::None,
            $confidential ? '$pbkdf2-sha256$i=1000$c2FsdA$a2V5' : null,
            [Url::fromString(self::REGISTERED)],
            [GrantType::AuthorizationCode],
            [ResponseType::Code],
            new DateTimeImmutable(),
            connections: [ConnectionName::defaultPool()],
        ));
    }
}
