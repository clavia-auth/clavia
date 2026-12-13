<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\OAuth2\RequestObject;

use Clavia\Domain\Client\ClientId;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectClaims;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectRefusal;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * What a verified request object must say (RFC 9101 §4, §6.3; FAPI 2.0 Message Signing §5.3.1;
 * docs/design/signed-authorization-requests.md §2).
 */
final class RequestObjectClaimsTest extends TestCase
{
    private const string ISSUER = 'https://auth.clavia.test';
    private const int NOW = 1_800_000_000;

    public function testAWellMadeObjectStands(): void
    {
        self::assertNull(self::check(self::claims()));
    }

    /** RFC 9101 §6.3: the object is the request; its own JWT claims are not parameters. */
    public function testItsParametersAreTheRequestWithoutTheJwtsOwnClaims(): void
    {
        $claims = new RequestObjectClaims(self::claims(['max_age' => 300, 'sub' => 'someone']));

        self::assertSame(
            [
                ['client_id', 'app'],
                ['response_type', 'code'],
                ['redirect_uri', 'https://app.test/cb'],
                ['max_age', '300'],
            ],
            $claims->parameters(),
        );
    }

    /** FAPI 2.0 Message Signing §5.3.1: `aud` is the issuer, or an array containing it. */
    public function testTheAudienceMayBeAnArrayHoldingTheIssuer(): void
    {
        self::assertNull(self::check(self::claims(['aud' => ['https://other.test', self::ISSUER]])));
    }

    /** An object made an hour ago, and good for no more than an hour, is the oldest accepted. */
    public function testTheLifetimeBoundsThemselvesAreTaken(): void
    {
        self::assertNull(self::check(self::claims(['nbf' => self::NOW - 3600, 'exp' => self::NOW + 1])), 'oldest nbf');
        self::assertNull(self::check(self::claims(['nbf' => self::NOW + 30, 'exp' => self::NOW + 3630])), 'skew');
    }

    /**
     * @param array<string, mixed> $override
     */
    #[DataProvider('refused')]
    public function testAnObjectThatDoesNotStandIsRefusedWithItsReason(
        array $override,
        RequestObjectRefusal $reason,
    ): void {
        self::assertSame($reason, self::check(array_filter(
            $override + self::claims(),
            static fn (mixed $value): bool => $value !== null,
        )));
    }

    /** @return iterable<string, array{array<string, mixed>, RequestObjectRefusal}> */
    public static function refused(): iterable
    {
        // RFC 9126 §3: the issuer is the client.
        yield 'no issuer' => [['iss' => null], RequestObjectRefusal::Issuer];
        yield 'another issuer' => [['iss' => 'other'], RequestObjectRefusal::Issuer];
        // RFC 9101 §6.3: the client the request is sent under.
        yield 'no client_id' => [['client_id' => null], RequestObjectRefusal::ClientId];
        yield 'another client_id' => [['client_id' => 'other', 'iss' => 'app'], RequestObjectRefusal::ClientId];
        yield 'no audience' => [['aud' => null], RequestObjectRefusal::Audience];
        yield 'another audience' => [['aud' => 'https://other.test'], RequestObjectRefusal::Audience];
        yield 'an audience array without the issuer' => [
            ['aud' => ['https://other.test']],
            RequestObjectRefusal::Audience,
        ];
        // FAPI 2.0 Message Signing §5.3.1, for every client.
        yield 'no exp' => [['exp' => null], RequestObjectRefusal::Lifetime];
        yield 'no nbf' => [['nbf' => null], RequestObjectRefusal::Lifetime];
        yield 'expired' => [['nbf' => self::NOW - 600, 'exp' => self::NOW], RequestObjectRefusal::Lifetime];
        yield 'not yet valid' => [['nbf' => self::NOW + 31, 'exp' => self::NOW + 600], RequestObjectRefusal::Lifetime];
        yield 'valid longer than an hour' => [
            ['nbf' => self::NOW - 60, 'exp' => self::NOW + 3541],
            RequestObjectRefusal::Lifetime,
        ];
        yield 'made more than an hour ago' => [
            ['nbf' => self::NOW - 3601, 'exp' => self::NOW + 1],
            RequestObjectRefusal::Lifetime,
        ];
        yield 'times as strings' => [
            ['nbf' => (string) self::NOW, 'exp' => (string) (self::NOW + 60)],
            RequestObjectRefusal::Lifetime,
        ];
        // RFC 9101 §4.
        yield 'a nested request' => [['request' => 'eyJ...'], RequestObjectRefusal::NestedRequest];
        yield 'a nested request_uri' => [['request_uri' => 'urn:x'], RequestObjectRefusal::NestedRequest];
        // Every parameter is a string; `claims` is not supported.
        yield 'an object parameter' => [['claims' => ['userinfo' => []]], RequestObjectRefusal::Parameter];
        yield 'a boolean' => [['state' => true], RequestObjectRefusal::Parameter];
        yield 'a number but max_age' => [['state' => 7], RequestObjectRefusal::Parameter];
        yield 'a negative max_age' => [['max_age' => -1], RequestObjectRefusal::Parameter];
    }

    /**
     * @param array<string, mixed> $claims
     */
    private static function check(array $claims): ?RequestObjectRefusal
    {
        return new RequestObjectClaims($claims)->check(
            ClientId::fromString('app'),
            self::ISSUER,
            new DateTimeImmutable('@' . self::NOW),
        );
    }

    /**
     * @param array<string, mixed> $with
     *
     * @return array<string, mixed>
     */
    private static function claims(array $with = []): array
    {
        return [
            'iss' => 'app',
            'aud' => self::ISSUER,
            'client_id' => 'app',
            'nbf' => self::NOW - 60,
            'exp' => self::NOW + 600,
            'iat' => self::NOW,
            'jti' => 'one',
            'response_type' => 'code',
            'redirect_uri' => 'https://app.test/cb',
        ] + $with;
    }
}
