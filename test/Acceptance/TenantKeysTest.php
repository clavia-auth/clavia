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
use Clavia\Adapter\Secondary\Saml\Remote\CertificateCache;
use Clavia\Adapter\Secondary\Signing\Remote\PublicKeyCache;
use Clavia\Adapter\Secondary\Signing\Remote\TenantProviderKeys;
use Clavia\Application\Oidc\CompactJws;
use Clavia\Application\Port\TokenSigner;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Application\Tenancy\KeyCustody;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Audit\AuditEventType;
use Clavia\Domain\Audit\AuditLog;
use Clavia\Domain\Audit\AuditQuery;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\PageRequest;
use Clavia\Domain\Shared\RandomSource;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantKeyReferenceRepository;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\LocalProviderKeys;
use ClaviaTest\Support\Fake\LocalSigningKey;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\TestSigningKeys;
use ClaviaTest\Support\TestStorage;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWKSet;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Psr\Http\Message\ResponseInterface;

/**
 * docs/design/multi-tenancy-organisations.md §2, *Keys for tenants other than the system one*, §5.5, §7 rule 6: the
 * system tenant's operators name the keys another tenant keeps at the instance's provider, checked before they are
 * saved; that tenant then signs, publishes and decrypts with them; a reference is one tenant's.
 *
 * The provider is the test keys' (`local:<n>`, {@see LocalSigningKey}): the system tenant's through the custom backend
 * setting, every other tenant's through {@see LocalProviderKeys}, as the composition root builds AWS's or Azure's.
 */
final class TenantKeysTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

    private const string ARN = 'arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-12345678900';

    public function testASecondTenantSignsWithAProvidersKey(): void
    {
        $this->bootWithProviders();
        $acme = $this->aTenant('acme', 519);

        $set = $this->keys($acme, ['signing' => ['active' => 'local:3', 'next' => 'local:4']]);

        self::assertSame(StatusCodeInterface::STATUS_OK, $set->getStatusCode(), (string) $set->getBody());
        self::assertSame(
            [
                'signing' => ['active' => 'local:3', 'next' => 'local:4', 'retired' => []],
                'encryption' => null,
                'saml_signing' => null,
                'saml_encryption' => null,
            ],
            self::json($set),
        );
        $jwks = self::json($this->get('/oidc/jwks.json', host: 'auth.acme.clavia.test'));
        self::assertSame(
            [TestSigningKeys::publicJwk(3)->kid, TestSigningKeys::publicJwk(4)->kid],
            array_column((array) $jwks['keys'], 'kid'),
            'The active key, then the next one: the provider\'s alone.',
        );

        /** @var TenantScope $scope */
        $scope = $this->container()->get(TenantScope::class);
        /** @var TokenSigner $signer */
        $signer = $this->container()->get(TokenSigner::class);
        /** @var CompactJws $jws */
        $jws = $this->container()->get(CompactJws::class);
        /** @var KeyCustody $custody */
        $custody = $this->container()->get(KeyCustody::class);
        [$token, $kept] = $scope->within($acme->identity(), static fn (): array => [
            $jws->sign($signer->activeKey(), ['iss' => 'https://auth.acme.clavia.test'], 'JWT'),
            $custody->keepsSigningKeys(),
        ]);
        self::assertTrue(
            new JWSVerifier(new AlgorithmManager([new RS256()]))->verify(
                new CompactSerializer()->unserialize($token),
                JWKSet::createFromKeyData($jwks),
                0,
            )->isVerified(),
            'Signed by the provider, verified with what acme publishes.',
        );
        self::assertFalse($kept, 'Its signing keys are the provider\'s: this server makes and rotates none.');
        self::assertSame(
            [TestSigningKeys::publicJwk(0)->kid],
            array_column((array) self::json($this->get('/oidc/jwks.json'))['keys'], 'kid'),
            'The system tenant keeps its own.',
        );
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->keys($acme, ['signing' => ['active' => 'local:4', 'retired' => ['local:3']]])->getStatusCode(),
            'Rotated by moving the references.',
        );
        self::assertSame(
            [TestSigningKeys::publicJwk(4)->kid, TestSigningKeys::publicJwk(3)->kid],
            $this->kidsAt('auth.acme.clavia.test'),
        );
    }

    public function testAReferenceHeldByOneTenantIsRefusedToAnother(): void
    {
        $this->bootWithProviders();
        $acme = $this->aTenant('acme', 519);
        $globex = $this->aTenant('globex', 520);
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->keys($acme, ['signing' => ['active' => 'local:3']])->getStatusCode(),
        );

        $held = $this->keys($globex, ['signing' => ['active' => 'local:3']]);
        self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $held->getStatusCode(), (string) $held->getBody());
        self::assertStringNotContainsString('local:3', (string) $held->getBody(), 'Never the reference.');
        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->keys($globex, ['signing' => ['active' => 'local:0']])->getStatusCode(),
            'The system tenant\'s, which its settings name.',
        );
        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->keys($globex, ['signing' => ['active' => 'other:3']])->getStatusCode(),
            'acme\'s key under another spelling: a key is known by its thumbprint, not its reference.',
        );
        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->keys($globex, ['signing' => ['active' => 'other:0']])->getStatusCode(),
            'The system tenant\'s key under another spelling.',
        );
        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->keys($globex, [
                'saml_signing' => ['active' => 'other:1'],
                'saml_encryption' => ['active' => 'local:7'],
            ])->getStatusCode(),
            'The system tenant\'s SAML key, which its settings name by ARN.',
        );
        self::assertSame(
            StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
            $this->keys($globex, [
                'signing' => ['active' => 'local:8'],
                'encryption' => ['active' => 'other:8'],
            ])->getStatusCode(),
            'One key is one usage\'s.',
        );
        self::assertSame(
            ['signing' => null, 'encryption' => null, 'saml_signing' => null, 'saml_encryption' => null],
            self::json($this->api(
                RequestMethodInterface::METHOD_GET,
                '/api/v1/tenants/' . $globex->id->value . '/keys',
            )),
        );
    }

    public function testEachReferenceIsCheckedAtTheProviderBeforeItIsSaved(): void
    {
        $this->bootWithProviders();
        $acme = $this->aTenant('acme', 519);

        $unknown = $this->keys($acme, ['signing' => ['active' => 'local:3', 'next' => 'not-a-key']]);
        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $unknown->getStatusCode());
        /** @var array{errors: list<array{pointer?: string}>} $problem */
        $problem = json_decode((string) $unknown->getBody(), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('/signing/next', $problem['errors'][0]['pointer'] ?? null);
        self::assertStringNotContainsString('not-a-key', (string) $unknown->getBody());
        self::assertSame(
            StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
            $this->keys($acme, ['signing' => ['active' => 'local:3', 'retired' => ['local:3']]])->getStatusCode(),
            'A reference is named once.',
        );
        self::assertSame(
            StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
            $this->keys($acme, ['saml_signing' => ['active' => 'local:5']])->getStatusCode(),
            'The SAML pair goes together.',
        );
        self::assertSame(
            ['signing' => null, 'encryption' => null, 'saml_signing' => null, 'saml_encryption' => null],
            self::json($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/tenants/' . $acme->id->value . '/keys')),
            'Nothing was saved.',
        );

        $all = $this->keys($acme, [
            'encryption' => ['active' => 'local:4'],
            'saml_signing' => ['active' => 'local:5'],
            'saml_encryption' => ['active' => 'local:6'],
        ]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $all->getStatusCode(), (string) $all->getBody());
        $jwks = self::json($this->get('/oidc/jwks.json', host: 'auth.acme.clavia.test'));
        self::assertSame(['enc'], array_column((array) $jwks['keys'], 'use'), 'The provider\'s encryption key.');

        /** @var AuditLog $log */
        $log = $this->container()->get(AuditLog::class);
        $updated = $this->inSystemTenant(static fn () => $log->page(
            new AuditQuery([AuditEventType::TenantUpdated]),
            PageRequest::of(),
        ))->items;
        self::assertCount(1, $updated);
        self::assertSame(
            ['fields' => ['keys'], 'usages' => ['encryption', 'saml_signing', 'saml_encryption']],
            $updated[0]->details,
        );
    }

    public function testNoTenantKeepsKeysAtAProviderTheServerHasNot(): void
    {
        $this->boot();
        $this->adminToken();
        $acme = $this->aTenant('acme', 519);

        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->keys($acme, ['signing' => ['active' => 'local:3']])->getStatusCode(),
            'CLAVIA_SIGNING_BACKEND=postgres keeps every key in the database.',
        );
        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->api(
                RequestMethodInterface::METHOD_PUT,
                '/api/v1/tenants/' . TenantId::SYSTEM . '/keys',
                ['signing' => ['active' => 'local:3']],
            )->getStatusCode(),
            'The system tenant\'s keys are its settings\'.',
        );
    }

    /** The system tenant on the test keys' provider, and every other tenant's references built on it too. */
    private function bootWithProviders(): void
    {
        $this->boot([
            'CLAVIA_SIGNING_BACKEND' => LocalSigningKey::class,
            'CLAVIA_SIGNING_KEY_REF' => 'local:0',
            'CLAVIA_SAML_KEY_BACKEND' => 'aws-kms',
            'CLAVIA_SAML_SIGNING_KEY_REF' => self::ARN . '1',
            'CLAVIA_SAML_ENCRYPTION_KEY_REF' => self::ARN . '2',
        ]);
        $container = $this->container();
        /** @var TenantScope $scope */
        $scope = $container->get(TenantScope::class);
        /** @var TenantKeyReferenceRepository $references */
        $references = $container->get(TenantKeyReferenceRepository::class);
        /** @var PublicKeyCache $publicKeys */
        $publicKeys = $container->get(PublicKeyCache::class);
        /** @var CertificateCache $certificates */
        $certificates = $container->get(CertificateCache::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var RandomSource $random */
        $random = $container->get(RandomSource::class);
        /** @var CurrentHosts $hosts */
        $hosts = $container->get(CurrentHosts::class);
        $container->setService(TenantProviderKeys::class, new TenantProviderKeys(
            $scope,
            $references,
            new LocalProviderKeys(),
            new LocalProviderKeys(),
            SigningAlgorithm::RS256,
            $publicKeys,
            $certificates,
            $clock,
            $random,
            $hosts,
        ));
        $this->adminToken();
    }

    /** @return list<mixed> The kids a host's JWKS lists, in order. */
    private function kidsAt(string $host): array
    {
        return array_column((array) self::json($this->get('/oidc/jwks.json', host: $host))['keys'], 'kid');
    }

    /** @param array<string, array<string, mixed>> $keys */
    private function keys(Tenant $tenant, array $keys): ResponseInterface
    {
        return $this->api(RequestMethodInterface::METHOD_PUT, '/api/v1/tenants/' . $tenant->id->value . '/keys', $keys);
    }

    private function aTenant(string $slug, int $seed): Tenant
    {
        $tenant = Tenant::create(
            TenantSlug::fromString($slug),
            TenantName::fromString(ucfirst($slug)),
            new FrozenClock(),
            new SeededRandomSource($seed),
        );
        new PhpDbTenantRepository(TestStorage::database())->add($tenant);

        return $tenant;
    }
}
