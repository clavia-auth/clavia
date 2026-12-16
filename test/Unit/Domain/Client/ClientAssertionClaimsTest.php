<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Client;

use Clavia\Domain\Client\ClientAssertionClaims;
use Clavia\Domain\Client\ClientAssertionRefusal;
use Clavia\Domain\Client\ClientId;
use DateTimeImmutable;
use PHPUnit\Framework\TestCase;

/** RFC 7523 §3; the audience one string naming this server (OIDC Core §9, RFC 9126 §2), never a list. */
final class ClientAssertionClaimsTest extends TestCase
{
    private const string ISSUER = 'https://auth.clavia.test';
    private const string TOKEN_ENDPOINT = 'https://auth.clavia.test/oauth2/token';

    private DateTimeImmutable $now;

    #[\Override]
    protected function setUp(): void
    {
        $this->now = new DateTimeImmutable('@1800000000');
    }

    public function testAnAssertionThatHoldsGivesItsJtiAndExpiry(): void
    {
        $checked = $this->check([]);

        self::assertInstanceOf(ClientAssertionClaims::class, $checked);
        self::assertSame('jti-1', $checked->jti);
        self::assertSame(1_800_000_060, $checked->expiresAt->getTimestamp());
    }

    public function testTheIssuerAndSubjectAreTheClient(): void
    {
        $changes = [['iss' => 'reports-worker'], ['sub' => 'reports-worker'], ['iss' => null], ['sub' => null]];
        foreach ($changes as $changed) {
            self::assertSame(ClientAssertionRefusal::Subject, $this->check($changed), (string) json_encode($changed));
        }
    }

    public function testTheAudienceIsTheIssuerOrAnEndpointItWasSentTo(): void
    {
        self::assertInstanceOf(ClientAssertionClaims::class, $this->check(['aud' => self::TOKEN_ENDPOINT]));
    }

    /** A list, even holding the issuer, could be another server's assertion counted here (rfc7523bis). */
    public function testAnyOtherAudienceOrAListIsRefused(): void
    {
        foreach (
            [
                self::ISSUER . '/oauth2/introspect',
                [self::ISSUER],
                [self::ISSUER, 'https://elsewhere.example'],
                'https://auth.clavia.test/',
                'https://auth.acme.clavia.test',
                null,
            ] as $audience
        ) {
            self::assertSame(
                ClientAssertionRefusal::Audience,
                $this->check(['aud' => $audience]),
                (string) json_encode($audience),
            );
        }
    }

    public function testTheLifetimeIsBoundedFromNowAndFromItsIssue(): void
    {
        self::assertSame(ClientAssertionRefusal::Expired, $this->check(['exp' => 1_800_000_000 - 10]));
        self::assertInstanceOf(ClientAssertionClaims::class, $this->check(['exp' => 1_800_000_000 - 2]), 'The leeway.');
        self::assertSame(ClientAssertionRefusal::Lifetime, $this->check(['exp' => 1_800_000_000 + 301]));
        self::assertSame(
            ClientAssertionRefusal::Lifetime,
            $this->check(['iat' => 1_800_000_000 - 280, 'exp' => 1_800_000_000 + 60]),
            'Five minutes from its issue at most.',
        );
        self::assertSame(ClientAssertionRefusal::NotYetValid, $this->check(['iat' => 1_800_000_000 + 30]));
        self::assertSame(ClientAssertionRefusal::NotYetValid, $this->check(['nbf' => 1_800_000_000 + 30]));
        self::assertSame(ClientAssertionRefusal::Malformed, $this->check(['exp' => '1800000060']));
        self::assertSame(ClientAssertionRefusal::Malformed, $this->check(['exp' => null]));
    }

    /** A request object, signed with the same key and maybe seen in a browser, is never a credential. */
    public function testARequestObjectIsNeverAnAssertion(): void
    {
        $parameters = [
            'client_id' => 'reports-backend',
            'response_type' => 'code',
            'redirect_uri' => 'https://app.test/cb',
        ];
        foreach ($parameters as $name => $value) {
            self::assertSame(ClientAssertionRefusal::AnotherKind, $this->check([$name => $value]), $name);
        }
    }

    public function testAJtiIsAShortString(): void
    {
        foreach ([null, '', 42, str_repeat('j', 257)] as $jti) {
            self::assertSame(ClientAssertionRefusal::Jti, $this->check(['jti' => $jti]), (string) json_encode($jti));
        }
    }

    /** @param array<string, mixed> $changed Null removes the claim. */
    private function check(array $changed): ClientAssertionClaims|ClientAssertionRefusal
    {
        $claims = array_filter(
            $changed + [
                'iss' => 'reports-backend',
                'sub' => 'reports-backend',
                'aud' => self::ISSUER,
                'iat' => 1_800_000_000,
                'exp' => 1_800_000_060,
                'jti' => 'jti-1',
            ],
            static fn (mixed $value): bool => $value !== null,
        );

        return ClientAssertionClaims::check(
            $claims,
            ClientId::fromString('reports-backend'),
            [self::ISSUER, self::TOKEN_ENDPOINT],
            $this->now,
            300,
        );
    }
}
