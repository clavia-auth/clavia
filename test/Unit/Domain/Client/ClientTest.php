<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Client;

use Clavia\Domain\Authentication\MfaPolicy;
use Clavia\Domain\Claims\ClaimDestination;
use Clavia\Domain\Claims\ClaimMapping;
use Clavia\Domain\Claims\ClaimMappings;
use Clavia\Domain\Claims\ClaimName;
use Clavia\Domain\Claims\ClaimSource;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientJwk;
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\Client\ClientType;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\Client\InitiateLoginUri;
use Clavia\Domain\Client\JwksUri;
use Clavia\Domain\Client\ResponseType;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use Clavia\Domain\Shared\Base64Url;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\Url;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ClientTest extends TestCase
{
    public function testAPublicClientHasNoSecret(): void
    {
        $client = $this->register();

        self::assertTrue($client->isPublic());
        self::assertNull($client->secretHash());
        self::assertSame(ClientAuthMethod::None, $client->authMethod);
    }

    public function testAConfidentialClientKeepsTheHashOfItsSecret(): void
    {
        $client = $this->register(
            type: ClientType::Confidential,
            authMethod: ClientAuthMethod::ClientSecretPost,
            secretHash: '$hash$',
        );

        self::assertFalse($client->isPublic());
        self::assertSame('$hash$', $client->secretHash());
    }

    /**
     * RFC 6749 §2.1: the type is whether the client can keep a secret, so the type, the
     * secret and the authentication method have to tell the same story.
     */
    #[DataProvider('contradictions')]
    public function testARegistrationThatContradictsItselfIsRefused(
        ClientType $type,
        ClientAuthMethod $authMethod,
        ?string $secretHash,
    ): void {
        $this->expectException(InvalidValue::class);

        $this->register(type: $type, authMethod: $authMethod, secretHash: $secretHash);
    }

    /** @return iterable<string, array{ClientType, ClientAuthMethod, string|null}> */
    public static function contradictions(): iterable
    {
        yield 'public with a secret' => [ClientType::Public, ClientAuthMethod::None, '$hash$'];
        yield 'public authenticating with a secret' => [ClientType::Public, ClientAuthMethod::ClientSecretBasic, null];
        yield 'confidential without a secret' => [ClientType::Confidential, ClientAuthMethod::ClientSecretBasic, null];
        yield 'confidential with an empty one' => [ClientType::Confidential, ClientAuthMethod::ClientSecretBasic, ''];
        yield 'confidential not authenticating' => [ClientType::Confidential, ClientAuthMethod::None, '$hash$'];
    }

    public function testARedirectUriWithAFragmentIsRefused(): void
    {
        $this->expectException(InvalidValue::class);

        $this->register(redirectUris: [Url::fromString('https://app.example/cb#frag')]);
    }

    public function testAClientThatMayAskForACodeNeedsSomewhereToReceiveIt(): void
    {
        $this->expectException(InvalidValue::class);

        $this->register(redirectUris: []);
    }

    public function testAClientThatAsksForNoCodeNeedsNoRedirectUri(): void
    {
        $client = $this->register(redirectUris: [], grantTypes: [], responseTypes: []);

        self::assertSame([], $client->redirectUris);
        self::assertNull($client->soleRedirectUri());
    }

    public function testTheCodeGrantNeedsSomewhereToSendTheCodeToo(): void
    {
        $this->expectException(InvalidValue::class);

        $this->register(redirectUris: [], responseTypes: []);
    }

    public function testTheCodeResponseTypeAndTheCodeGrantComeTogether(): void
    {
        foreach ([[[GrantType::AuthorizationCode], []], [[], [ResponseType::Code]]] as [$grants, $responses]) {
            try {
                $this->register(grantTypes: $grants, responseTypes: $responses);
                self::fail('Half of the code flow was registered.');
            } catch (InvalidValue $refusal) {
                self::assertStringContainsString('go together', $refusal->getMessage());
            }
        }
    }

    public function testOnlyAConfidentialClientMayUseClientCredentials(): void
    {
        $this->expectException(InvalidValue::class);
        $this->expectExceptionMessageIsOrContains('confidential clients only');

        $this->register(grantTypes: [GrantType::ClientCredentials], responseTypes: []);
    }

    public function testADeviceNeedsNoRedirectUriAndMayBeRefreshed(): void
    {
        $device = $this->register(
            redirectUris: [],
            grantTypes: [GrantType::DeviceCode, GrantType::RefreshToken],
            responseTypes: [],
        );

        self::assertTrue($device->mayUseGrant(GrantType::DeviceCode));
        self::assertTrue($device->mayUseGrant(GrantType::RefreshToken));
    }

    public function testARefreshTokenNeedsAGrantThatActsForAPerson(): void
    {
        $this->expectException(InvalidValue::class);

        $this->register(
            type: ClientType::Confidential,
            authMethod: ClientAuthMethod::ClientSecretBasic,
            secretHash: '$hash$',
            redirectUris: [],
            grantTypes: [GrantType::ClientCredentials, GrantType::RefreshToken],
            responseTypes: [],
        );
    }

    public function testOnlyAFirstPartyApplicationMayUseTheDeviceGrant(): void
    {
        $this->expectExceptionObject(
            new InvalidValue('The device code grant is available to first-party applications only.'),
        );

        Client::register(
            ClientId::fromString('tpc_aaaaaaaaaaaaaaaaaaaaaa'),
            'Partner TV',
            ClientType::Public,
            ClientAuthMethod::None,
            null,
            [],
            [GrantType::DeviceCode],
            [],
            new DateTimeImmutable('2026-01-15T10:00:00Z'),
        );
    }

    public function testReconfiguringChecksTheResultAsANewRegistrationWouldBe(): void
    {
        $client = $this->register();

        $renamed = $client->reconfigure(
            'Renamed',
            $client->redirectUris,
            $client->grantTypes,
            $client->responseTypes,
            $client->authMethod,
        );
        self::assertSame('Renamed', $renamed->name);
        self::assertTrue($renamed->id->equals($client->id));
        self::assertEquals($client->createdAt, $renamed->createdAt);

        $this->expectException(InvalidValue::class);
        $client->reconfigure('App', [], $client->grantTypes, $client->responseTypes, $client->authMethod);
    }

    public function testOnlyAConfidentialClientCanBeRelievedOfPkce(): void
    {
        $confidential = $this->register(
            type: ClientType::Confidential,
            authMethod: ClientAuthMethod::ClientSecretBasic,
            secretHash: 'hash',
        );

        self::assertTrue($confidential->requiresPkce, 'Required unless an operator says otherwise.');
        $relieved = $confidential->withPkceRequired(false);
        self::assertFalse($relieved->requiresPkce);
        self::assertFalse($relieved->withSecretHash('new-hash')->requiresPkce, 'Kept through other changes.');
        self::assertTrue($relieved->withPkceRequired(true)->requiresPkce);

        $this->expectException(InvalidValue::class);
        $this->expectExceptionMessageIsOrContains('Only a confidential client can do without PKCE.');
        $this->register()->withPkceRequired(false);
    }

    public function testOnlyAConfidentialClientHasASecretToRotate(): void
    {
        $confidential = $this->register(
            type: ClientType::Confidential,
            authMethod: ClientAuthMethod::ClientSecretBasic,
            secretHash: 'old-hash',
        );

        self::assertSame('new-hash', $confidential->withSecretHash('new-hash')->secretHash());

        $this->expectException(InvalidValue::class);
        $this->register()->withSecretHash('new-hash');
    }

    public function testANameLongerThan120BytesIsRefused(): void
    {
        self::assertSame(str_repeat('n', 120), $this->register(name: str_repeat('n', 120))->name);

        $this->expectException(InvalidValue::class);

        $this->register(name: str_repeat('n', 121));
    }

    public function testARedirectUriMatchesOnlyExactly(): void
    {
        $client = $this->register(redirectUris: [Url::fromString('https://app.example/cb')]);

        self::assertTrue($client->hasRedirectUri('https://app.example/cb'));
    }

    /**
     * No prefix, wildcard or normalisation matching: each of these is a classic route to
     * an open redirect, and with it to a stolen authorization code (OAuth 2.1 §2.3.1).
     */
    #[DataProvider('lookalikes')]
    public function testALookalikeRedirectUriDoesNotMatch(string $candidate): void
    {
        $client = $this->register(redirectUris: [Url::fromString('https://app.example/cb')]);

        self::assertFalse($client->hasRedirectUri($candidate));
    }

    /** @return iterable<string, array{string}> */
    public static function lookalikes(): iterable
    {
        yield 'a longer path' => ['https://app.example/cb/extra'];
        yield 'a trailing slash' => ['https://app.example/cb/'];
        yield 'a query added' => ['https://app.example/cb?next=https://evil.example'];
        yield 'a fragment added' => ['https://app.example/cb#x'];
        yield 'another scheme' => ['http://app.example/cb'];
        yield 'an explicit default port' => ['https://app.example:443/cb'];
        yield 'another case' => ['https://APP.example/cb'];
        yield 'a subdomain' => ['https://evil.app.example/cb'];
        yield 'a suffix domain' => ['https://app.example.evil.example/cb'];
        yield 'userinfo' => ['https://app.example@evil.example/cb'];
        yield 'a dot segment' => ['https://app.example/x/../cb'];
        yield 'percent-encoded' => ['https://app.example/%63b'];
        yield 'a prefix' => ['https://app.example/c'];
        yield 'empty' => [''];
    }

    /** RFC 8252 §7.3: a native application's loopback redirect takes the port it picked when it ran. */
    #[DataProvider('loopbackPorts')]
    public function testAPublicClientsPortlessLoopbackUriMatchesOnAnyPort(string $registered, string $requested): void
    {
        self::assertTrue($this->register(redirectUris: [Url::fromString($registered)])->hasRedirectUri($requested));
    }

    /** @return iterable<string, array{string, string}> */
    public static function loopbackPorts(): iterable
    {
        yield 'IPv4, a high port' => ['http://127.0.0.1/cb', 'http://127.0.0.1:53211/cb'];
        yield 'IPv4, the lowest port' => ['http://127.0.0.1/cb', 'http://127.0.0.1:1/cb'];
        yield 'IPv4, the highest port' => ['http://127.0.0.1/cb', 'http://127.0.0.1:65535/cb'];
        yield 'IPv4, no port at all' => ['http://127.0.0.1/cb', 'http://127.0.0.1/cb'];
        yield 'IPv6' => ['http://[::1]/cb', 'http://[::1]:8080/cb'];
        yield 'a query kept' => ['http://127.0.0.1/cb?app=1', 'http://127.0.0.1:8080/cb?app=1'];
        yield 'no path' => ['http://127.0.0.1', 'http://127.0.0.1:8080'];
    }

    /** Only the port may differ, only for a portless loopback literal, only for a public client. */
    #[DataProvider('loopbackLookalikes')]
    public function testEverythingButThePortStillMatchesExactly(string $registered, string $requested): void
    {
        self::assertFalse($this->register(redirectUris: [Url::fromString($registered)])->hasRedirectUri($requested));
    }

    /** @return iterable<string, array{string, string}> */
    public static function loopbackLookalikes(): iterable
    {
        yield 'another path' => ['http://127.0.0.1/cb', 'http://127.0.0.1:8080/other'];
        yield 'a longer path' => ['http://127.0.0.1/cb', 'http://127.0.0.1:8080/cb/x'];
        yield 'a query added' => ['http://127.0.0.1/cb', 'http://127.0.0.1:8080/cb?x=1'];
        yield 'another scheme' => ['http://127.0.0.1/cb', 'https://127.0.0.1:8080/cb'];
        yield 'another host' => ['http://127.0.0.1/cb', 'http://127.0.0.2:8080/cb'];
        yield 'the other loopback' => ['http://127.0.0.1/cb', 'http://[::1]:8080/cb'];
        yield 'localhost by name, registered' => ['http://localhost/cb', 'http://localhost:8080/cb'];
        yield 'localhost by name, requested' => ['http://127.0.0.1/cb', 'http://localhost:8080/cb'];
        yield 'a registered port is exact' => ['http://127.0.0.1:3000/cb', 'http://127.0.0.1:4000/cb'];
        yield 'port zero' => ['http://127.0.0.1/cb', 'http://127.0.0.1:0/cb'];
        yield 'a leading zero' => ['http://127.0.0.1/cb', 'http://127.0.0.1:08080/cb'];
        yield 'past the last port' => ['http://127.0.0.1/cb', 'http://127.0.0.1:65536/cb'];
        yield 'an empty port' => ['http://127.0.0.1/cb', 'http://127.0.0.1:/cb'];
        yield 'userinfo' => ['http://127.0.0.1/cb', 'http://127.0.0.1:8080@evil.example/cb'];
        yield 'a host after it' => ['http://127.0.0.1', 'http://127.0.0.1:8080.evil.example'];
        yield 'a fragment' => ['http://127.0.0.1/cb', 'http://127.0.0.1:8080/cb#x'];
        yield 'a longer host' => ['http://127.0.0.1/cb', 'http://127.0.0.10:8080/cb'];
    }

    public function testAConfidentialClientsLoopbackUriMatchesOnlyExactly(): void
    {
        $client = $this->register(
            type: ClientType::Confidential,
            authMethod: ClientAuthMethod::ClientSecretBasic,
            secretHash: '$pbkdf2-sha256$i=1000$c2FsdA$a2V5',
            redirectUris: [Url::fromString('http://127.0.0.1/cb')],
        );

        self::assertTrue($client->hasRedirectUri('http://127.0.0.1/cb'));
        self::assertFalse($client->hasRedirectUri('http://127.0.0.1:8080/cb'));
        self::assertSame(['http://127.0.0.1'], $client->redirectOrigins());
    }

    public function testAPortlessLoopbackOriginTakesAnyPortInTheFormOrigins(): void
    {
        $client = $this->register(redirectUris: [
            Url::fromString('http://127.0.0.1/cb'),
            Url::fromString('http://[::1]/cb'),
            Url::fromString('http://127.0.0.1:3000/cb'),
        ]);

        self::assertSame(['http://127.0.0.1:*', 'http://[::1]:*', 'http://127.0.0.1:3000'], $client->redirectOrigins());
    }

    public function testTheRedirectOriginsAreTheDistinctOriginsOfTheRedirectUris(): void
    {
        $client = $this->register(redirectUris: [
            Url::fromString('https://app.example/cb'),
            Url::fromString('https://app.example/other?x=1'),
            Url::fromString('https://app.example:8443/cb'),
            Url::fromString('http://localhost:3000/callback'),
        ]);

        self::assertSame(
            ['https://app.example', 'https://app.example:8443', 'http://localhost:3000'],
            $client->redirectOrigins(),
        );
    }

    /** A sign-in submitted after the request expired is sent to the start address: its origin may end a form. */
    public function testTheFormOriginsAddTheSignInStartAddressOnce(): void
    {
        $client = $this->register(redirectUris: [Url::fromString('https://app.example/cb')]);
        self::assertSame(['https://app.example'], $client->formOrigins());

        $sameOrigin = $client->withInitiateLoginUri(InitiateLoginUri::fromString('https://app.example/sign-in'));
        self::assertSame(['https://app.example'], $sameOrigin->formOrigins());

        $elsewhere = $client->withInitiateLoginUri(InitiateLoginUri::fromString('https://login.app.example/start'));
        self::assertSame(['https://app.example', 'https://login.app.example'], $elsewhere->formOrigins());
        self::assertSame(['https://app.example'], $elsewhere->redirectOrigins(), 'Redirects go nowhere new.');
    }

    public function testTheSoleRedirectUriIsOnlyThereWhenThereIsExactlyOne(): void
    {
        $one = $this->register(redirectUris: [Url::fromString('https://app.example/cb')]);
        $two = $this->register(redirectUris: [
            Url::fromString('https://app.example/cb'),
            Url::fromString('https://app.example/other'),
        ]);

        self::assertSame('https://app.example/cb', $one->soleRedirectUri()?->value);
        self::assertNull($two->soleRedirectUri());
    }

    public function testGrantsAndResponseTypesAreOptIn(): void
    {
        $registered = $this->register();
        $bare = $this->register(redirectUris: [], grantTypes: [], responseTypes: []);

        self::assertTrue($registered->mayUseGrant(GrantType::AuthorizationCode));
        self::assertTrue($registered->mayUseResponseType(ResponseType::Code));
        self::assertFalse($bare->mayUseGrant(GrantType::AuthorizationCode));
        self::assertFalse($bare->mayUseResponseType(ResponseType::Code));
    }

    public function testDuplicatesAreDroppedFromTheLists(): void
    {
        $client = $this->register(
            grantTypes: [GrantType::AuthorizationCode, GrantType::AuthorizationCode],
            responseTypes: [ResponseType::Code, ResponseType::Code],
        );

        self::assertSame([GrantType::AuthorizationCode], $client->grantTypes);
        self::assertSame([ResponseType::Code], $client->responseTypes);
    }

    public function testItsCustomClaimsSurviveEveryOtherChange(): void
    {
        $claims = ClaimMappings::of([ClaimMapping::forApplication(
            ClaimName::fromString('tenant', onAnApi: false),
            ClaimSource::fromString('app_metadata.tenant'),
            [ClaimDestination::IdToken],
        )]);
        $client = $this->register()->withClaims($claims);

        foreach (
            [
            $client->withConnections([]),
            $client->reconfigure(
                'Renamed',
                $client->redirectUris,
                $client->grantTypes,
                $client->responseTypes,
                $client->authMethod,
                null,
            ),
            $client->withBackChannelLogout(null),
            $client->withPkceRequired(true),
            $client->requiringMfa(MfaPolicy::Required),
            $client->withPushedAuthorizationRequestsRequired(true),
            $client->withDpopRequired(true),
            ] as $changed
        ) {
            self::assertSame($claims->toJson(), $changed->claims->toJson());
        }
        self::assertTrue($this->register()->claims->isEmpty());
    }

    public function testAThirdPartyApplicationTakesNoCustomClaims(): void
    {
        $partner = Client::register(
            ClientId::fromString('tpc_partner'),
            'Partner',
            ClientType::Public,
            ClientAuthMethod::None,
            null,
            [Url::fromString('https://partner.example/cb')],
            [GrantType::AuthorizationCode],
            [ResponseType::Code],
            new DateTimeImmutable('2026-01-15T10:00:00Z'),
        );
        self::assertTrue($partner->withClaims(ClaimMappings::none())->claims->isEmpty(), 'None is always allowed.');

        $this->expectException(InvalidValue::class);
        $partner->withClaims(ClaimMappings::of([ClaimMapping::forApplication(
            ClaimName::fromString('tenant', onAnApi: false),
            ClaimSource::fromString('app_metadata.tenant'),
            [ClaimDestination::IdToken],
        )]));
    }

    /** RFC 7591 §2: keys, kept through the client's other changes, and removed by setting none. */
    public function testAClientRegistersTheKeysThatVerifyWhatItSigns(): void
    {
        $client = $this->register();
        self::assertNull($client->jwks, 'No keys unless registered.');
        self::assertFalse($client->requiresSignedRequestObject);

        $keyed = $client->withRequestObjects(self::keys(), RequestObjectAlgorithm::ES256, true);
        self::assertSame(self::keys()->toArray(), $keyed->jwks?->toArray());
        self::assertSame(RequestObjectAlgorithm::ES256, $keyed->requestObjectAlgorithm);
        self::assertTrue($keyed->requiresSignedRequestObject);
        self::assertSame(
            self::keys()->toArray(),
            $keyed->requiringMfa(MfaPolicy::Required)->jwks?->toArray(),
            'Kept through other changes.',
        );

        $bare = $keyed->withRequestObjects(null, null, false);
        self::assertNull($bare->jwks);
        self::assertNull($bare->requestObjectAlgorithm);
    }

    /** RFC 9101 §10.5: a client required to sign its requests has keys to verify them with. */
    public function testRequiringSignedRequestObjectsNeedsKeys(): void
    {
        $this->expectException(InvalidValue::class);

        $this->register()->withRequestObjects(null, null, true);
    }

    public function testKeysCannotBeRemovedFromAClientRequiredToSign(): void
    {
        $keyed = $this->register()->withRequestObjects(self::keys(), null, true);

        $this->expectException(InvalidValue::class);
        $keyed->withRequestObjects(null, null, true);
    }

    /** RFC 8725 §3.1: the algorithm a client pins is one of its keys can verify. */
    public function testThePinnedAlgorithmIsOneAKeySuits(): void
    {
        $this->expectException(InvalidValue::class);

        $this->register()->withRequestObjects(self::keys(), RequestObjectAlgorithm::RS256, false);
    }

    /** RFC 7591 §2: keys held here or published at a URL, never both. */
    public function testAClientPublishesItsKeysOrRegistersThemNeverBoth(): void
    {
        $uri = JwksUri::fromString('https://app.example/jwks.json');
        $publishing = $this->register()->withRequestObjects(null, null, true, $uri);

        self::assertSame($uri, $publishing->jwksUri);
        self::assertTrue($publishing->hasKeys(), 'Published keys are keys enough to require signing.');
        self::assertFalse($this->register()->hasKeys());

        $this->expectException(InvalidValue::class);
        $this->register()->withRequestObjects(self::keys(), null, false, $uri);
    }

    private static function keys(): ClientJwks
    {
        return ClientJwks::of([ClientJwk::fromArray([
            'kty' => 'EC',
            'crv' => 'P-256',
            'kid' => 'app-1',
            'x' => Base64Url::encode(str_repeat("\1", 32)),
            'y' => Base64Url::encode(str_repeat("\2", 32)),
        ])]);
    }

    /**
     * @param list<Url>|null     $redirectUris
     * @param list<GrantType>    $grantTypes
     * @param list<ResponseType> $responseTypes
     */
    private function register(
        string $name = 'App',
        ClientType $type = ClientType::Public,
        ClientAuthMethod $authMethod = ClientAuthMethod::None,
        ?string $secretHash = null,
        ?array $redirectUris = null,
        array $grantTypes = [GrantType::AuthorizationCode],
        array $responseTypes = [ResponseType::Code],
    ): Client {
        return Client::register(
            ClientId::fromString('app'),
            $name,
            $type,
            $authMethod,
            $secretHash,
            $redirectUris ?? [Url::fromString('https://app.example/cb')],
            $grantTypes,
            $responseTypes,
            new DateTimeImmutable('2026-01-15T10:00:00Z'),
        );
    }
}
