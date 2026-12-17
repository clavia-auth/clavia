<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Configuration;

use Clavia\Configuration\ClientRegistration;
use Clavia\Configuration\EmailBackend;
use Clavia\Configuration\Environment;
use Clavia\Configuration\InvalidSettings;
use Clavia\Configuration\SamlKeyBackend;
use Clavia\Configuration\Settings;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SettingsTest extends TestCase
{
    /** @var array<string, string> */
    private const array MINIMAL = ['CLAVIA_ROOT_DOMAIN' => 'acme.com'];

    /**
     * Every development default that must be changed for a real environment to start.
     *
     * @var array<string, string>
     */
    private const array PRODUCTION = [
        'CLAVIA_ROOT_DOMAIN' => 'acme.com',
        'CLAVIA_ENV' => 'production',
        'CLAVIA_EMAIL_BACKEND' => 'smtp',
        'CLAVIA_SMTP_HOST' => 'smtp.acme.com',
        'CLAVIA_SIGNING_BACKEND' => 'aws-kms',
        'CLAVIA_SIGNING_KEY_REF' => 'arn:aws:kms:eu-west-3:000000000000:key/1234',
        'CLAVIA_POSTGRES_APP_PASSWORD' => 'a-password-somebody-chose',
    ];

    public function testTheRootDomainIsRequired(): void
    {
        $this->expectException(InvalidSettings::class);
        $this->expectExceptionMessageIsOrContains('CLAVIA_ROOT_DOMAIN is required.');

        Settings::fromEnvironment([]);
    }

    public function testEverythingElseHasADefault(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL);

        self::assertSame(Environment::Development, $settings->env);
        self::assertTrue($settings->isDevelopment());
        self::assertSame('postgres', $settings->signingBackend);
        self::assertSame('RS256', $settings->signingAlgorithm);
        self::assertSame(EmailBackend::Console, $settings->emailBackend);
        self::assertSame(ClientRegistration::Off, $settings->clientRegistration);
        self::assertSame(30, $settings->clientRegistrationUnusedLifetime);
        self::assertSame(60, $settings->authorizationCodeLifetime);
        self::assertSame(['openid', 'profile', 'email', 'offline_access'], $settings->scopesSupported);
        self::assertSame([], $settings->trustedProxies);
        self::assertTrue($settings->sessionCookieSecure);
        self::assertNull($settings->devAutologinEmail);
        self::assertSame([], $settings->warnings());
    }

    public function testTheIssuerIsDerivedFromTheRootDomain(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL);

        // Every other address is the system tenant's, derived from these (TenantHostsTest).
        self::assertSame('https://auth.acme.com', $settings->issuerUrl);
        self::assertNull($settings->managementApiIdentifier);
    }

    public function testTheRootDomainIsNormalised(): void
    {
        $settings = Settings::fromEnvironment(['CLAVIA_ROOT_DOMAIN' => '  ACME.com. ']);

        self::assertSame('acme.com', $settings->rootDomain);
        self::assertSame('https://auth.acme.com', $settings->issuerUrl);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function domainsThatAreNotBareNames(): iterable
    {
        yield 'a scheme' => ['https://acme.com'];
        yield 'a port' => ['acme.com:8443'];
        yield 'a path' => ['acme.com/idp'];
        yield 'a single label' => ['localhost'];
        yield 'a leading hyphen' => ['-acme.com'];
        yield 'an underscore' => ['ac_me.com'];
    }

    #[DataProvider('domainsThatAreNotBareNames')]
    public function testTheRootDomainMustBeABareDomain(string $domain): void
    {
        $this->expectException(InvalidSettings::class);
        $this->expectExceptionMessageIsOrContains('CLAVIA_ROOT_DOMAIN must be a bare domain');

        Settings::fromEnvironment(['CLAVIA_ROOT_DOMAIN' => $domain]);
    }

    public function testAnExplicitIssuerLosesItsTrailingSlash(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_ISSUER_URL' => 'https://login.acme.com/']);

        self::assertSame('https://login.acme.com', $settings->issuerUrl);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function issuersThatAreRefused(): iterable
    {
        yield 'not a URL' => ['login.acme.com', 'must be an absolute URL'];
        yield 'a query' => ['https://login.acme.com?tenant=1', 'no query or fragment'];
        yield 'a fragment' => ['https://login.acme.com#top', 'no query or fragment'];
        yield 'plaintext off loopback' => ['http://login.acme.com', 'must use https'];
    }

    #[DataProvider('issuersThatAreRefused')]
    public function testTheIssuerMustBeAnHttpsUrlWithNoQueryOrFragment(string $issuer, string $reason): void
    {
        $this->expectException(InvalidSettings::class);
        $this->expectExceptionMessageIsOrContains($reason);

        Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_ISSUER_URL' => $issuer]);
    }

    /** docs/design/open-client-registration.md §3: never deleted with a live refresh token. */
    public function testAnIdleUnvettedClientOutlivesARefreshToken(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL + [
            'CLAVIA_REFRESH_TOKEN_LIFETIME' => (string) (30 * 86400),
            'CLAVIA_CLIENT_REGISTRATION_OPEN_IDLE_LIFETIME' => '31',
        ]);
        self::assertSame(31, $settings->clientRegistrationOpenIdleLifetime);

        $this->expectException(InvalidSettings::class);
        $this->expectExceptionMessageIsOrContains('CLAVIA_CLIENT_REGISTRATION_OPEN_IDLE_LIFETIME');
        Settings::fromEnvironment(self::MINIMAL + [
            'CLAVIA_REFRESH_TOKEN_LIFETIME' => (string) (30 * 86400),
            'CLAVIA_CLIENT_REGISTRATION_OPEN_IDLE_LIFETIME' => '30',
        ]);
    }

    #[DataProvider('loopbackIssuers')]
    public function testAPlaintextIssuerIsAllowedOnLoopbackInDevelopment(string $issuer): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_ISSUER_URL' => $issuer]);

        self::assertSame($issuer, $settings->issuerUrl);
    }

    #[DataProvider('loopbackIssuers')]
    public function testAPlaintextIssuerIsRefusedOutsideDevelopmentEvenOnLoopback(string $issuer): void
    {
        $this->expectException(InvalidSettings::class);
        $this->expectExceptionMessageIsOrContains('must use https');

        Settings::fromEnvironment(self::PRODUCTION + ['CLAVIA_ISSUER_URL' => $issuer]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function loopbackIssuers(): iterable
    {
        yield 'localhost' => ['http://localhost:8080'];
        yield 'IPv4' => ['http://127.0.0.1:8080'];
        yield 'IPv6' => ['http://[::1]:8080'];
    }

    public function testConnectionUrlsAreAssembledFromTheirParts(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL + [
            'CLAVIA_POSTGRES_HOST' => 'db',
            'CLAVIA_POSTGRES_PORT' => '5432',
            'CLAVIA_POSTGRES_USER' => 'clavia',
            'CLAVIA_POSTGRES_PASSWORD' => 'p@ss:w/rd',
            'CLAVIA_POSTGRES_DB' => 'idp',
            'CLAVIA_REDIS_HOST' => 'redis',
            'CLAVIA_REDIS_DB' => '2',
        ]);

        // The application as a role of its own, the migrations as the owner (docs/design/multi-tenancy.md §3).
        self::assertSame('postgresql://clavia_app:clavia_app@db:5432/idp', $settings->databaseUrl);
        self::assertSame('postgresql://clavia:p%40ss%3Aw%2Frd@db:5432/idp', $settings->databaseMigrationUrl);
        self::assertSame('redis://redis:6379/2', $settings->redisUrl);

        $named = Settings::fromEnvironment(self::MINIMAL + [
            'CLAVIA_POSTGRES_APP_USER' => 'idp_app',
            'CLAVIA_POSTGRES_APP_PASSWORD' => 's3cr:t',
        ]);
        self::assertSame('postgresql://idp_app:s3cr%3At@localhost:5433/clavia', $named->databaseUrl);
    }

    public function testTheApplicationRolesPasswordIsRequiredOutsideDevelopment(): void
    {
        $variables = self::PRODUCTION;
        unset($variables['CLAVIA_POSTGRES_APP_PASSWORD']);

        try {
            Settings::fromEnvironment($variables);
            self::fail('Production started with the development password.');
        } catch (InvalidSettings $refused) {
            self::assertStringContainsString('CLAVIA_POSTGRES_APP_PASSWORD is required', $refused->getMessage());
        }

        $whole = Settings::fromEnvironment($variables + [
            'CLAVIA_DATABASE_URL' => 'postgresql://clavia_app:secret@db.internal:5432/clavia',
        ]);
        self::assertSame('postgresql://clavia_app:secret@db.internal:5432/clavia', $whole->databaseUrl);
    }

    public function testTheApplicationAndTheMigrationsNeverConnectAsOneRole(): void
    {
        foreach (
            [
                ['CLAVIA_DATABASE_URL' => 'postgresql://clavia:secret@db:5432/clavia'],
                ['CLAVIA_POSTGRES_APP_USER' => 'clavia'],
                [
                    'CLAVIA_DATABASE_URL' => 'postgresql://owner:a@db:5432/clavia',
                    'CLAVIA_DATABASE_MIGRATION_URL' => 'postgresql://owner:b@db:5432/clavia',
                ],
            ] as $variables
        ) {
            try {
                Settings::fromEnvironment(self::MINIMAL + $variables);
                self::fail('One role for both was accepted: ' . implode(', ', array_keys($variables)));
            } catch (InvalidSettings $refused) {
                self::assertStringContainsString('name the same role', $refused->getMessage());
            }
        }
    }

    public function testExplicitConnectionUrlsWin(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL + [
            'CLAVIA_DATABASE_URL' => 'postgresql://app@rds.internal:5432/clavia',
            'CLAVIA_DATABASE_MIGRATION_URL' => 'postgresql://owner@rds.internal:5432/clavia',
            'CLAVIA_REDIS_URL' => 'redis://cache.internal:6380/0',
        ]);

        self::assertSame('postgresql://app@rds.internal:5432/clavia', $settings->databaseUrl);
        self::assertSame('postgresql://owner@rds.internal:5432/clavia', $settings->databaseMigrationUrl);
        self::assertSame('redis://cache.internal:6380/0', $settings->redisUrl);
    }

    public function testAnEmptyVariableCountsAsUnset(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL + [
            'CLAVIA_SECRET_ENCRYPTION_KEY' => '',
            'CLAVIA_ID_TOKEN_LIFETIME' => ' ',
        ]);

        self::assertNull($settings->secretEncryptionKey);
        self::assertSame(300, $settings->idTokenLifetime);
    }

    public function testVariablesWithoutThePrefixAreIgnored(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL + ['ENV' => 'production', 'ROOT_DOMAIN' => 'evil.com']);

        self::assertSame(Environment::Development, $settings->env);
        self::assertSame('acme.com', $settings->rootDomain);
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function malformedValues(): iterable
    {
        yield 'a word for an integer' => ['CLAVIA_ID_TOKEN_LIFETIME', 'soon', 'must be an integer'];
        yield 'a fraction for an integer' => ['CLAVIA_ID_TOKEN_LIFETIME', '1.5', 'must be an integer'];
        yield 'zero for a lifetime' => ['CLAVIA_ID_TOKEN_LIFETIME', '0', 'must be at least 1'];
        yield 'a long-lived code' => ['CLAVIA_AUTHORIZATION_CODE_LIFETIME', '601', 'must be at most 600'];
        yield 'a port out of range' => ['CLAVIA_POSTGRES_PORT', '70000', 'must be at most 65535'];
        yield 'a negative Redis database' => ['CLAVIA_REDIS_DB', '-1', 'must be at least 0'];
        yield 'too many recovery codes' => ['CLAVIA_MFA_RECOVERY_CODE_COUNT', '21', 'must be at most 20'];
        yield 'a maybe for a boolean' => ['CLAVIA_SOCIAL_AUTO_LINK', 'maybe', 'must be true or false'];
        yield 'an unknown environment' => ['CLAVIA_ENV', 'prod', 'must be one of development, staging, production'];
        yield 'an unknown mail backend' => ['CLAVIA_EMAIL_BACKEND', 'sendmail', 'must be one of console, smtp, none'];
        yield 'an unknown client registration' => [
            'CLAVIA_CLIENT_REGISTRATION',
            'anybody',
            'must be one of off, token, open',
        ];
        yield 'a JSON object for a list' => ['CLAVIA_SCOPES_SUPPORTED', '[{"a":1}]', 'must be a list of strings'];
        yield 'broken JSON for a list' => ['CLAVIA_SCOPES_SUPPORTED', '["openid"', 'must be a list of strings'];
        yield 'a hostname for a proxy' => ['CLAVIA_TRUSTED_PROXIES', 'lb.internal', 'must be IP addresses'];
        yield 'an impossible prefix' => ['CLAVIA_TRUSTED_PROXIES', '10.0.0.0/33', 'must be IP addresses'];
    }

    #[DataProvider('malformedValues')]
    public function testAMalformedValueNamesItsVariable(string $variable, string $value, string $reason): void
    {
        $this->expectException(InvalidSettings::class);
        $this->expectExceptionMessageMatches(
            sprintf('/^%s .*%s/', preg_quote($variable, '/'), preg_quote($reason, '/')),
        );

        Settings::fromEnvironment(self::MINIMAL + [$variable => $value]);
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function booleanWords(): iterable
    {
        foreach (['1', 'true', 'TRUE', 't', 'yes', 'Y', 'on'] as $word) {
            yield $word => [$word, true];
        }
        foreach (['0', 'false', 'False', 'f', 'no', 'N', 'off'] as $word) {
            yield $word => [$word, false];
        }
    }

    #[DataProvider('booleanWords')]
    public function testBooleansAcceptTheUsualWords(string $word, bool $expected): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_SOCIAL_AUTO_LINK' => $word]);

        self::assertSame($expected, $settings->socialAutoLink);
    }

    public function testListsAcceptJsonOrSeparators(): void
    {
        $json = Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_SCOPES_SUPPORTED' => '["openid", "email"]']);
        $plain = Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_SCOPES_SUPPORTED' => 'openid, email  phone']);

        self::assertSame(['openid', 'email'], $json->scopesSupported);
        self::assertSame(['openid', 'email', 'phone'], $plain->scopesSupported);
    }

    public function testTrustedProxiesAreAddressesRangesOrAWildcard(): void
    {
        $listed = Settings::fromEnvironment(
            self::MINIMAL + ['CLAVIA_TRUSTED_PROXIES' => '10.0.0.0/8, 192.168.1.4 fd00::/8'],
        );
        $any = Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_TRUSTED_PROXIES' => '10.0.0.1,*']);

        self::assertSame(['10.0.0.0/8', '192.168.1.4', 'fd00::/8'], $listed->trustedProxies);
        self::assertSame(['*'], $any->trustedProxies);
    }

    public function testTheSamlKeysAreKeptInPostgresAndRotatedAfterAFortnightByDefault(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL);

        self::assertSame(SamlKeyBackend::Postgres, $settings->samlKeyBackend);
        self::assertSame(14, $settings->samlKeyOverlapDays);
        self::assertSame(
            30,
            Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_SAML_KEY_OVERLAP_DAYS' => '30'])->samlKeyOverlapDays,
        );
    }

    public function testARemoteSamlKeyBackendNamesBothKeysANextPairWholeAndEachKeyOnce(): void
    {
        $arn = static fn (int $n): string
            => 'arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-12345678900' . $n;
        $remote = ['CLAVIA_SAML_KEY_BACKEND' => 'aws-kms'];
        $settings = Settings::fromEnvironment(self::MINIMAL + $remote + [
            'CLAVIA_SAML_SIGNING_KEY_REF' => $arn(1),
            'CLAVIA_SAML_ENCRYPTION_KEY_REF' => $arn(2),
            'CLAVIA_SAML_NEXT_SIGNING_KEY_REF' => $arn(3),
            'CLAVIA_SAML_NEXT_ENCRYPTION_KEY_REF' => $arn(4),
            'CLAVIA_SAML_RETIRED_ENCRYPTION_KEY_REFS' => $arn(5),
        ]);
        self::assertSame(SamlKeyBackend::AwsKms, $settings->samlKeyBackend);
        self::assertSame([$arn(5)], $settings->samlRetiredEncryptionKeyRefs);

        $refused = [
            'no reference' => $remote,
            'no encryption key' => $remote + ['CLAVIA_SAML_SIGNING_KEY_REF' => $arn(1)],
            'half a next pair' => $remote + [
                'CLAVIA_SAML_SIGNING_KEY_REF' => $arn(1),
                'CLAVIA_SAML_ENCRYPTION_KEY_REF' => $arn(2),
                'CLAVIA_SAML_NEXT_SIGNING_KEY_REF' => $arn(3),
            ],
            'one key twice' => $remote + [
                'CLAVIA_SAML_SIGNING_KEY_REF' => $arn(1),
                'CLAVIA_SAML_ENCRYPTION_KEY_REF' => $arn(1),
            ],
            'references with postgres' => ['CLAVIA_SAML_SIGNING_KEY_REF' => $arn(1)],
        ];
        foreach ($refused as $case => $variables) {
            try {
                Settings::fromEnvironment(self::MINIMAL + $variables);
                self::fail($case . ' was accepted.');
            } catch (InvalidSettings $refusal) {
                self::assertStringContainsString('CLAVIA_SAML_', $refusal->getMessage(), $case);
            }
        }
    }

    public function testAnEncryptionKeyDecryptsAWeekAfterItRetiresByDefaultADayToNinetyDays(): void
    {
        self::assertSame(7, Settings::fromEnvironment(self::MINIMAL)->encryptionKeyGraceDays);
        foreach (['0', '91'] as $days) {
            try {
                Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_ENCRYPTION_KEY_GRACE_DAYS' => $days]);
                self::fail($days . ' days was accepted.');
            } catch (InvalidSettings $refused) {
                self::assertStringContainsString('CLAVIA_ENCRYPTION_KEY_GRACE_DAYS', $refused->getMessage());
            }
        }
    }

    /** docs/design/encrypted-request-objects.md §3: a built-in KMS's references, each once, a next beside an active. */
    public function testEncryptionKeyReferencesAreAKmssAndEachNamesOneKey(): void
    {
        $arn = static fn (int $n): string
            => 'arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-12345678900' . $n;
        $aws = ['CLAVIA_SIGNING_BACKEND' => 'aws-kms', 'CLAVIA_SIGNING_KEY_REF' => $arn(1)];
        $settings = Settings::fromEnvironment(self::MINIMAL + $aws + [
            'CLAVIA_ENCRYPTION_KEY_REF' => $arn(2),
            'CLAVIA_ENCRYPTION_NEXT_KEY_REF' => $arn(3),
            'CLAVIA_ENCRYPTION_RETIRED_KEY_REFS' => $arn(4) . ',' . $arn(5),
        ]);
        self::assertSame($arn(2), $settings->encryptionKeyRef);
        self::assertSame([$arn(4), $arn(5)], $settings->encryptionRetiredKeyRefs);

        $refused = [
            'with postgres' => ['CLAVIA_ENCRYPTION_KEY_REF' => $arn(2)],
            'with a backend of the operator\'s own' => [
                'CLAVIA_SIGNING_BACKEND' => \stdClass::class,
                'CLAVIA_SIGNING_KEY_REF' => 'key',
                'CLAVIA_ENCRYPTION_KEY_REF' => $arn(2),
            ],
            'a next key alone' => $aws + ['CLAVIA_ENCRYPTION_NEXT_KEY_REF' => $arn(3)],
            'one key twice' => $aws + [
                'CLAVIA_ENCRYPTION_KEY_REF' => $arn(2),
                'CLAVIA_ENCRYPTION_RETIRED_KEY_REFS' => $arn(2),
            ],
        ];
        foreach ($refused as $case => $variables) {
            try {
                Settings::fromEnvironment(self::MINIMAL + $variables);
                self::fail($case . ' was accepted.');
            } catch (InvalidSettings $refusal) {
                self::assertStringContainsString('CLAVIA_ENCRYPTION_', $refusal->getMessage(), $case);
            }
        }
    }

    public function testTheSamlKeyOverlapIsADayToNinetyDays(): void
    {
        foreach (['0', '91'] as $days) {
            try {
                Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_SAML_KEY_OVERLAP_DAYS' => $days]);
                self::fail($days . ' days was accepted.');
            } catch (InvalidSettings $refused) {
                self::assertStringContainsString('CLAVIA_SAML_KEY_OVERLAP_DAYS', $refused->getMessage());
            }
        }
    }

    public function testARemoteSigningBackendNeedsItsKeyReference(): void
    {
        $this->expectException(InvalidSettings::class);
        $this->expectExceptionMessageIsOrContains("CLAVIA_SIGNING_BACKEND='aws-kms' requires CLAVIA_SIGNING_KEY_REF");

        Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_SIGNING_BACKEND' => 'aws-kms']);
    }

    public function testANextKeyIsNamedForARemoteBackendOnlyAndIsNeitherTheActiveNorARetiredOne(): void
    {
        $remote = [
            'CLAVIA_SIGNING_BACKEND' => 'aws-kms',
            'CLAVIA_SIGNING_KEY_REF' => 'key-3',
            'CLAVIA_SIGNING_RETIRED_KEY_REFS' => 'key-2',
        ];

        self::assertSame(
            'key-4',
            Settings::fromEnvironment(self::MINIMAL + $remote + ['CLAVIA_SIGNING_NEXT_KEY_REF' => 'key-4'])
                ->signingNextKeyRef,
        );
        self::assertNull(Settings::fromEnvironment(self::MINIMAL)->signingNextKeyRef);

        $refusals = [
            'the postgres backend keeps its own next key' => ['CLAVIA_SIGNING_NEXT_KEY_REF' => 'key-4'],
            'neither the active one nor a retired one' => $remote + ['CLAVIA_SIGNING_NEXT_KEY_REF' => 'key-3'],
            'nor a retired one' => $remote + ['CLAVIA_SIGNING_NEXT_KEY_REF' => 'key-2'],
        ];
        foreach ($refusals as $message => $variables) {
            try {
                Settings::fromEnvironment($variables + self::MINIMAL);
                self::fail($message);
            } catch (InvalidSettings $refused) {
                self::assertStringContainsString($message, $refused->getMessage());
            }
        }
    }

    public function testRetiredKeysAreListedForARemoteBackendOnly(): void
    {
        $remote = ['CLAVIA_SIGNING_BACKEND' => 'aws-kms', 'CLAVIA_SIGNING_KEY_REF' => 'key-3'];

        $settings = Settings::fromEnvironment(
            self::MINIMAL + $remote + ['CLAVIA_SIGNING_RETIRED_KEY_REFS' => 'key-2, key-1'],
        );

        self::assertSame(['key-2', 'key-1'], $settings->signingRetiredKeyRefs);
        self::assertSame([], Settings::fromEnvironment(self::MINIMAL)->signingRetiredKeyRefs);

        $refusals = [
            'the postgres backend retires its own keys' => ['CLAVIA_SIGNING_RETIRED_KEY_REFS' => 'key-1'],
            'never the active one' => $remote + ['CLAVIA_SIGNING_RETIRED_KEY_REFS' => 'key-1,key-3'],
            'each retired key once' => $remote + ['CLAVIA_SIGNING_RETIRED_KEY_REFS' => 'key-1,key-1'],
        ];
        foreach ($refusals as $message => $variables) {
            try {
                Settings::fromEnvironment($variables + self::MINIMAL);
                self::fail($message);
            } catch (InvalidSettings $refused) {
                self::assertStringContainsString($message, $refused->getMessage());
            }
        }
    }

    public function testAnAzureApplicationIsNamedWholeAndProvedOneWay(): void
    {
        $application = [
            'CLAVIA_AZURE_TENANT_ID' => 'tenant',
            'CLAVIA_AZURE_CLIENT_ID' => 'client',
            'CLAVIA_AZURE_CLIENT_SECRET' => 'secret',
        ];
        self::assertSame('secret', Settings::fromEnvironment(self::MINIMAL + $application)->azureClientSecret);
        // A client id alone selects a user-assigned managed identity.
        $identity = Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_AZURE_CLIENT_ID' => 'client']);
        self::assertSame('client', $identity->azureClientId);

        $federated = ['CLAVIA_AZURE_TENANT_ID' => 'tenant', 'CLAVIA_AZURE_CLIENT_ID' => 'client'];
        $refusals = [
            'not both' => $application + ['CLAVIA_AZURE_FEDERATED_TOKEN_FILE' => '/var/run/token'],
            'needs CLAVIA_AZURE_TENANT_ID and CLAVIA_AZURE_CLIENT_ID' => ['CLAVIA_AZURE_CLIENT_SECRET' => 'secret'],
            // file_get_contents() would fetch a URL: the token file is a file in the pod, or nothing.
            'never a URL' => $federated + [
                'CLAVIA_AZURE_FEDERATED_TOKEN_FILE' => 'https://attacker.example/token',
            ],
            'an absolute path' => $federated + ['CLAVIA_AZURE_FEDERATED_TOKEN_FILE' => 'token'],
        ];
        $pod = Settings::fromEnvironment(self::MINIMAL + $federated + [
            'CLAVIA_AZURE_FEDERATED_TOKEN_FILE' => '/var/run/secrets/azure/tokens/azure-identity-token',
        ]);
        self::assertSame('/var/run/secrets/azure/tokens/azure-identity-token', $pod->azureFederatedTokenFile);
        foreach ($refusals as $message => $variables) {
            try {
                Settings::fromEnvironment($variables + self::MINIMAL);
                self::fail($message);
            } catch (InvalidSettings $refused) {
                self::assertStringContainsString($message, $refused->getMessage());
            }
        }
    }

    public function testAProductionConfigurationIsAccepted(): void
    {
        $settings = Settings::fromEnvironment(self::PRODUCTION);

        self::assertSame(Environment::Production, $settings->env);
        self::assertFalse($settings->isDevelopment());
        // Its KMS keeps the system tenant's keys alone, which is said, and nothing else is.
        self::assertCount(1, $settings->warnings());
        self::assertStringContainsString('every other tenant keeps its signing', $settings->warnings()[0]);
    }

    public function testARemoteBackendSaysWhereTheOtherTenantsKeysAre(): void
    {
        $postgres = Settings::fromEnvironment(self::MINIMAL);
        self::assertSame([], $postgres->warnings(), 'Every tenant keeps its keys alike.');

        foreach (
            [
                self::PRODUCTION,
                self::MINIMAL + [
                    'CLAVIA_SAML_KEY_BACKEND' => 'aws-kms',
                    'CLAVIA_SAML_SIGNING_KEY_REF' => 'arn:aws:kms:eu-west-3:000000000000:key/1',
                    'CLAVIA_SAML_ENCRYPTION_KEY_REF' => 'arn:aws:kms:eu-west-3:000000000000:key/2',
                ],
            ] as $variables
        ) {
            self::assertStringContainsString(
                'The settings name the system tenant\'s keys at the provider',
                implode("\n", Settings::fromEnvironment($variables)->warnings()),
            );
        }
    }

    /** docs/design/multi-tenancy.md §7 rule 7: passkeys scoped to the root are within reach of every tenant. */
    public function testARelyingPartyAtTheRootSaysEveryTenantsHostIsUnderIt(): void
    {
        $atTheRoot = Settings::fromEnvironment(self::MINIMAL + [
            'CLAVIA_ISSUER_URL' => 'https://auth.acme.com',
            'CLAVIA_WEBAUTHN_RP_ID' => 'acme.com',
        ]);
        self::assertStringContainsString(
            'every tenant\'s sign-in host among them',
            implode("\n", $atTheRoot->warnings()),
        );

        $atTheHost = Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_ISSUER_URL' => 'https://auth.acme.com']);
        self::assertSame([], $atTheHost->warnings(), 'The sign-in host is no parent of a tenant\'s.');
    }

    public function testThePostgresSigningBackendInProductionIsAWarningNotAnError(): void
    {
        $settings = Settings::fromEnvironment([
            'CLAVIA_SIGNING_BACKEND' => 'postgres',
            'CLAVIA_SIGNING_KEY_REF' => '',
        ] + self::PRODUCTION);

        self::assertCount(1, $settings->warnings());
        self::assertStringContainsString('CLAVIA_SIGNING_BACKEND=postgres in production', $settings->warnings()[0]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function developmentOnlyShortcuts(): iterable
    {
        yield 'auto-login' => ['CLAVIA_DEV_AUTOLOGIN_EMAIL', 'dev@acme.com'];
        yield 'insecure session cookie' => ['CLAVIA_SESSION_COOKIE_SECURE', 'false'];
        yield 'console mail' => ['CLAVIA_EMAIL_BACKEND', 'console'];
        yield 'private outbound addresses' => ['CLAVIA_OUTBOUND_ALLOW_PRIVATE_ADDRESSES', 'true'];
        yield 'a KMS emulator' => ['CLAVIA_AWS_KMS_ENDPOINT_URL', 'http://localhost:4566'];
    }

    #[DataProvider('developmentOnlyShortcuts')]
    public function testDevelopmentShortcutsAreRefusedOutsideDevelopment(string $variable, string $value): void
    {
        foreach (['staging', 'production'] as $env) {
            try {
                /** @var array<string, string> $variables */
                $variables = [$variable => $value, 'CLAVIA_ENV' => $env] + self::PRODUCTION;
                Settings::fromEnvironment($variables);
                self::fail(sprintf('%s=%s was accepted in %s.', $variable, $value, $env));
            } catch (InvalidSettings $refusal) {
                self::assertStringContainsString($variable, $refusal->getMessage());
                self::assertStringContainsString("'" . $env . "'", $refusal->getMessage());
            }
        }
    }

    public function testSmtpWithoutAServerIsRefusedEverywhere(): void
    {
        $this->expectException(InvalidSettings::class);
        $this->expectExceptionMessageIsOrContains('CLAVIA_EMAIL_BACKEND=smtp requires CLAVIA_SMTP_HOST');

        Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_EMAIL_BACKEND' => 'smtp']);
    }

    public function testTheSenderDefaultsToTheDomain(): void
    {
        self::assertSame('no-reply@acme.com', Settings::fromEnvironment(self::MINIMAL)->emailSender());
        self::assertSame(
            'login@acme.com',
            Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_EMAIL_FROM' => 'login@acme.com'])->emailSender(),
        );
    }

    #[DataProvider('developmentOnlyShortcuts')]
    public function testDevelopmentShortcutsAreAllowedInDevelopment(string $variable, string $value): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL + [$variable => $value]);

        self::assertTrue($settings->isDevelopment());
    }

    public function testEveryParameterMapsToAPrefixedUpperSnakeCaseVariable(): void
    {
        self::assertSame('CLAVIA_ROOT_DOMAIN', Settings::variableName('rootDomain'));
        self::assertSame('CLAVIA_ENV', Settings::variableName('env'));
        self::assertSame('CLAVIA_AWS_KMS_ENDPOINT_URL', Settings::variableName('awsKmsEndpointUrl'));
        self::assertSame('CLAVIA_SMTP_STARTTLS', Settings::variableName('smtpStarttls'));
    }

    public function testInfrastructureSubdomainsAreReserved(): void
    {
        self::assertSame(['auth', 'management', 'www'], Settings::RESERVED_SUBDOMAIN_LABELS);
        self::assertNotContains('api', Settings::RESERVED_SUBDOMAIN_LABELS);
    }

    // ── Fine-grained authorization ──────────────────────────────────────────────

    public function testTheDecisionEngineIsOffUntilItsUrlIsSet(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL);

        self::assertNull($settings->fgaUrl);
        self::assertNull($settings->fgaApiKey);
        self::assertSame(2, $settings->fgaTimeout);
    }

    public function testTheDecisionEngineIsAPrivateAddressWithItsKey(): void
    {
        // Infrastructure, like the database: a private address on plain http is what it is.
        $settings = Settings::fromEnvironment(self::MINIMAL + [
            'CLAVIA_FGA_URL' => 'http://openfga:8080',
            'CLAVIA_FGA_API_KEY' => str_repeat('k', 16),
            'CLAVIA_FGA_TIMEOUT' => '10',
        ]);

        self::assertSame('http://openfga:8080', $settings->fgaUrl);
        self::assertSame(str_repeat('k', 16), $settings->fgaApiKey);
        self::assertSame(10, $settings->fgaTimeout);
    }

    /** @return iterable<string, array{array<string, string>, string}> */
    public static function unusableDecisionEngines(): iterable
    {
        $key = ['CLAVIA_FGA_API_KEY' => str_repeat('k', 16)];

        yield 'a URL without its key' => [['CLAVIA_FGA_URL' => 'http://openfga:8080'], 'requires CLAVIA_FGA_API_KEY'];
        yield 'a key too short' => [
            ['CLAVIA_FGA_URL' => 'http://openfga:8080', 'CLAVIA_FGA_API_KEY' => str_repeat('k', 15)],
            'requires CLAVIA_FGA_API_KEY',
        ];
        yield 'a key too long' => [
            ['CLAVIA_FGA_URL' => 'http://openfga:8080', 'CLAVIA_FGA_API_KEY' => str_repeat('k', 513)],
            'requires CLAVIA_FGA_API_KEY',
        ];
        yield 'a key without a URL' => [$key, 'without CLAVIA_FGA_URL'];
        yield 'not http' => [['CLAVIA_FGA_URL' => 'grpc://openfga:8081'] + $key, 'http or https'];
        yield 'no host' => [['CLAVIA_FGA_URL' => 'http:///stores'] + $key, 'http or https'];
        yield 'credentials' => [['CLAVIA_FGA_URL' => 'http://fga:secret@openfga:8080'] + $key, 'no credentials'];
        yield 'a query' => [['CLAVIA_FGA_URL' => 'http://openfga:8080/?x=1'] + $key, 'no credentials'];
        yield 'a fragment' => [['CLAVIA_FGA_URL' => 'http://openfga:8080/#x'] + $key, 'no credentials'];
        yield 'not a URL' => [['CLAVIA_FGA_URL' => 'http://open fga'] + $key, 'http or https'];
        yield 'a timeout of zero' => [
            ['CLAVIA_FGA_URL' => 'http://openfga:8080', 'CLAVIA_FGA_TIMEOUT' => '0'] + $key,
            'CLAVIA_FGA_TIMEOUT must be at least 1',
        ];
        yield 'a timeout past ten seconds' => [
            ['CLAVIA_FGA_URL' => 'http://openfga:8080', 'CLAVIA_FGA_TIMEOUT' => '11'] + $key,
            'CLAVIA_FGA_TIMEOUT must be at most 10',
        ];
    }

    /** @param array<string, string> $variables */
    #[DataProvider('unusableDecisionEngines')]
    public function testAnUnusableDecisionEngineIsRefusedAtStartup(array $variables, string $reason): void
    {
        try {
            Settings::fromEnvironment(self::MINIMAL + $variables);
            self::fail('The settings were accepted.');
        } catch (InvalidSettings $refused) {
            self::assertStringContainsString($reason, $refused->getMessage());
            // The key is a credential: never quoted back.
            self::assertStringNotContainsString('kkkkkkkkkkkkkkk', $refused->getMessage());
            self::assertStringNotContainsString('secret', $refused->getMessage());
        }
    }

    // ── Passkeys ────────────────────────────────────────────────────────────────

    public function testTheBreachedPasswordCheckIsOffUnlessTurnedOn(): void
    {
        // It calls a third party, so an operator chooses it.
        self::assertFalse(Settings::fromEnvironment(self::MINIMAL)->breachedPasswordCheck);
        self::assertTrue(
            Settings::fromEnvironment(['CLAVIA_BREACHED_PASSWORD_CHECK' => 'true'] + self::MINIMAL)
                ->breachedPasswordCheck,
        );
    }

    public function testPasskeysAreOnAndBoundToTheSignInHostByDefault(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL);

        self::assertTrue($settings->passkeysEnabled);
        self::assertSame('auth.acme.com', $settings->webauthnRpId);
        self::assertSame('acme.com', $settings->webauthnRpName);
        self::assertSame(300, $settings->webauthnCeremonyLifetime);
        self::assertSame(10, $settings->passkeyMaxPerUser);
        self::assertSame(600, $settings->passkeyReauthWindow);
        self::assertSame(30, $settings->passkeyOfferIntervalDays);
        self::assertSame(1, $settings->clientRegistrationOpenUnusedLifetime);
        self::assertSame(45, $settings->clientRegistrationOpenIdleLifetime);
        self::assertTrue($settings->passkeySatisfiesMfa);
    }

    public function testTheRelyingPartyFollowsAnExplicitIssuerPortIncluded(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_ISSUER_URL' => 'https://login.acme.com:8443']);

        self::assertSame('login.acme.com', $settings->webauthnRpId);
        self::assertSame('https://login.acme.com:8443', $settings->issuerUrl);
    }

    public function testTheRelyingPartyMayBeTheRootDomainAndKeepsItsName(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL + [
            'CLAVIA_WEBAUTHN_RP_ID' => 'ACME.com.',
            'CLAVIA_WEBAUTHN_RP_NAME' => ' Acme Inc. ',
        ]);

        self::assertSame('acme.com', $settings->webauthnRpId);
        self::assertSame('Acme Inc.', $settings->webauthnRpName);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function relyingPartiesThatAreRefused(): iterable
    {
        yield 'another domain' => ['evil.example'];
        yield 'a public suffix' => ['com'];
        yield 'below the sign-in host' => ['sso.auth.acme.com'];
        yield 'a sibling of the sign-in host' => ['management.acme.com'];
        yield 'not a domain' => ['https://auth.acme.com'];
    }

    #[DataProvider('relyingPartiesThatAreRefused')]
    public function testARelyingPartyNoBrowserWouldAcceptIsRefusedAtStartup(string $rpId): void
    {
        $this->expectException(InvalidSettings::class);
        $this->expectExceptionMessageIsOrContains('CLAVIA_WEBAUTHN_RP_ID');

        Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_WEBAUTHN_RP_ID' => $rpId]);
    }

    public function testWithPasskeysOffTheRelyingPartyIsNotChecked(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL + [
            'CLAVIA_PASSKEYS_ENABLED' => 'false',
            'CLAVIA_WEBAUTHN_RP_ID' => 'evil.example',
        ]);

        self::assertFalse($settings->passkeysEnabled);
    }

    #[DataProvider('loopbackIssuers')]
    public function testAPlaintextLoopbackIssuerTurnsPasskeysOffAndSaysSo(string $issuer): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL + ['CLAVIA_ISSUER_URL' => $issuer]);

        self::assertFalse($settings->passkeysEnabled);
        self::assertCount(1, $settings->warnings());
        self::assertStringContainsString('Passkeys are off', $settings->warnings()[0]);
    }

    #[DataProvider('passkeyBounds')]
    public function testPasskeyNumbersAreBounded(string $variable, string $value): void
    {
        $this->expectException(InvalidSettings::class);

        Settings::fromEnvironment(self::MINIMAL + [$variable => $value]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function passkeyBounds(): iterable
    {
        yield 'a ceremony too short' => ['CLAVIA_WEBAUTHN_CEREMONY_LIFETIME', '59'];
        yield 'a ceremony too long' => ['CLAVIA_WEBAUTHN_CEREMONY_LIFETIME', '601'];
        yield 'no passkey at all' => ['CLAVIA_PASSKEY_MAX_PER_USER', '0'];
        yield 'too many passkeys' => ['CLAVIA_PASSKEY_MAX_PER_USER', '51'];
        yield 'a window too short' => ['CLAVIA_PASSKEY_REAUTH_WINDOW', '59'];
        yield 'a window too long' => ['CLAVIA_PASSKEY_REAUTH_WINDOW', '86401'];
        yield 'no day for an unvetted client' => ['CLAVIA_CLIENT_REGISTRATION_OPEN_UNUSED_LIFETIME', '0'];
        yield 'more than a month for an unvetted client' => ['CLAVIA_CLIENT_REGISTRATION_OPEN_UNUSED_LIFETIME', '31'];
        yield 'no days between passkey offers' => ['CLAVIA_PASSKEY_OFFER_INTERVAL_DAYS', '0'];
        yield 'more than a year between passkey offers' => ['CLAVIA_PASSKEY_OFFER_INTERVAL_DAYS', '366'];
    }

    public function testTheLanguagesAreEnglishAndFrenchWithEnglishTheDefault(): void
    {
        $settings = Settings::fromEnvironment(self::MINIMAL);

        self::assertSame(['en', 'fr'], $settings->languages);
        self::assertSame('en', $settings->defaultLanguage);
    }

    /** docs/design/translated-sign-in-pages.md §3. */
    #[DataProvider('languagesThatAreRefused')]
    public function testALanguageIsATagOfferedOnceTheDefaultAmongThem(
        string $languages,
        string $default,
        string $reason,
    ): void {
        $this->expectException(InvalidSettings::class);
        $this->expectExceptionMessageIsOrContains($reason);

        Settings::fromEnvironment(
            self::MINIMAL + ['CLAVIA_LANGUAGES' => $languages, 'CLAVIA_DEFAULT_LANGUAGE' => $default],
        );
    }

    /** @return iterable<string, array{string, string, string}> */
    public static function languagesThatAreRefused(): iterable
    {
        yield 'not a tag' => ['en fr_FR', 'en', 'is not a language'];
        yield 'a path' => ['en ../etc', 'en', 'is not a language'];
        yield 'twice' => ['en fr FR', 'en', 'names a language twice'];
        yield 'a default not offered' => ['en fr', 'de', 'is not one of CLAVIA_LANGUAGES'];
    }
}
