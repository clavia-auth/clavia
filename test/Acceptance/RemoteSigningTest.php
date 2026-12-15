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
use Clavia\Adapter\Secondary\Signing\PerTenantTokenSigner;
use Clavia\Adapter\Secondary\Signing\Postgres\PostgresTokenSigner;
use Clavia\Application\Development\SeedDevelopmentData;
use Clavia\Application\Oidc\Keys\GenerateSigningKey;
use Clavia\Application\Port\KeysAtTheProvider;
use Clavia\Application\Port\SigningKeyStore;
use Clavia\Application\Port\TokenSigner;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Configuration\InvalidSettings;
use Clavia\Domain\Tenancy\Tenant;
use Clavia\Domain\Tenancy\TenantName;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\LocalHsm;
use ClaviaTest\Support\Fake\LocalSigningKey;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\OidcFixtures;
use ClaviaTest\Support\TestStorage;
use Laminas\ServiceManager\Exception\ServiceNotCreatedException;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * The remote signing backends as the composition root builds them: from settings alone,
 * refusing at boot what could only fail later, and — through a custom backend, a key the
 * server never holds — issuing tokens a relying party verifies with the published JWKS.
 */
final class RemoteSigningTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use OidcFixtures;

    private const string CUSTOM = LocalSigningKey::class;

    public function testThePostgresBackendIsTheDefault(): void
    {
        self::assertInstanceOf(PostgresTokenSigner::class, $this->container()->get(TokenSigner::class));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function cloudKeys(): iterable
    {
        yield 'AWS KMS' => ['aws-kms', 'arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab'];
        yield 'Google Cloud KMS' => [
            'gcp-kms',
            'projects/p/locations/europe-west1/keyRings/clavia/cryptoKeys/signing/cryptoKeyVersions/1',
        ];
        yield 'Azure Key Vault' => [
            'azure-key-vault',
            'https://clavia.vault.azure.net/keys/signing/0123456789abcdef0123456789abcdef',
        ];
    }

    #[DataProvider('cloudKeys')]
    public function testACloudBackendIsBuiltWithoutCallingItsProvider(string $backend, string $reference): void
    {
        // No credentials and no network here: building must not need either, or a server
        // whose provider is briefly unreachable could not start.
        $this->boot(['CLAVIA_SIGNING_BACKEND' => $backend, 'CLAVIA_SIGNING_KEY_REF' => $reference]);

        // The provider's signer, for the system tenant; every other tenant's keys are its own rows.
        self::assertInstanceOf(PerTenantTokenSigner::class, $this->container()->get(TokenSigner::class));
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function mutableReferences(): iterable
    {
        yield 'an AWS alias' => ['aws-kms', 'alias/clavia', 'an alias can be repointed'];
        yield 'a Cloud KMS key without its version' => [
            'gcp-kms',
            'projects/p/locations/l/keyRings/r/cryptoKeys/signing',
            'cryptoKeyVersions/N',
        ];
        yield 'a Key Vault key without its version' => [
            'azure-key-vault',
            'https://clavia.vault.azure.net/keys/signing',
            'versioned URL',
        ];
    }

    #[DataProvider('mutableReferences')]
    public function testAReferenceThatCouldNameAnotherKeyTomorrowIsRefusedAtBoot(
        string $backend,
        string $reference,
        string $why,
    ): void {
        $this->boot(['CLAVIA_SIGNING_BACKEND' => $backend, 'CLAVIA_SIGNING_KEY_REF' => $reference]);

        self::assertStringContainsString($why, $this->refusalOf(TokenSigner::class));
    }

    public function testARetiredKeyIsCheckedLikeTheActiveOne(): void
    {
        $this->boot([
            'CLAVIA_SIGNING_BACKEND' => 'aws-kms',
            'CLAVIA_SIGNING_KEY_REF' => 'arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab',
            'CLAVIA_SIGNING_RETIRED_KEY_REFS' => 'alias/old',
        ]);

        self::assertStringContainsString('an alias can be repointed', $this->refusalOf(TokenSigner::class));
    }

    public function testAKeyIdWithoutARegionIsRefusedAtBoot(): void
    {
        $previous = getenv('AWS_REGION');
        putenv('AWS_REGION');
        try {
            $this->boot([
                'CLAVIA_SIGNING_BACKEND' => 'aws-kms',
                'CLAVIA_SIGNING_KEY_REF' => '1234abcd-12ab-34cd-56ef-1234567890ab',
            ]);

            self::assertStringContainsString('needs CLAVIA_AWS_REGION', $this->refusalOf(TokenSigner::class));

            $this->boot([
                'CLAVIA_SIGNING_BACKEND' => 'aws-kms',
                'CLAVIA_SIGNING_KEY_REF' => '1234abcd-12ab-34cd-56ef-1234567890ab',
                'CLAVIA_AWS_REGION' => 'eu-west-3',
            ]);
            self::assertInstanceOf(PerTenantTokenSigner::class, $this->container()->get(TokenSigner::class));
        } finally {
            putenv($previous === false ? 'AWS_REGION' : 'AWS_REGION=' . $previous);
        }
    }

    public function testANameThatIsNeitherABackendNorAKeyClassIsRefused(): void
    {
        foreach (['not-a-backend', 'stdClass'] as $backend) {
            $this->boot(['CLAVIA_SIGNING_BACKEND' => $backend, 'CLAVIA_SIGNING_KEY_REF' => 'x']);

            self::assertStringContainsString(
                "CLAVIA_SIGNING_BACKEND='{$backend}' is neither a built-in backend (postgres, aws-kms, gcp-kms, "
                . 'azure-key-vault) nor a class implementing',
                $this->refusalOf(TokenSigner::class),
            );
        }
    }

    public function testACustomBackendIsBuiltFromItsReferenceAndItsOwnRefusalsAreReported(): void
    {
        $this->boot(['CLAVIA_SIGNING_BACKEND' => self::CUSTOM, 'CLAVIA_SIGNING_KEY_REF' => 'elsewhere']);

        self::assertSame("A local key is 'local:<n>', not 'elsewhere'.", $this->refusalOf(TokenSigner::class));
    }

    public function testTokensSignedByAKeyTheServerNeverHoldsVerifyAgainstItsJwks(): void
    {
        $this->bootCustom();
        $this->user();
        $this->publicClient();

        $published = self::json($this->get('/oidc/jwks.json'));
        $tokens = $this->completeFlow('openid');
        $idToken = $this->verifiedIdToken($tokens['id_token'] ?? null);

        /** @var array{keys: list<array{kid: string}>} $published */
        self::assertSame(
            [new LocalHsm(5)->kid(), new LocalHsm(6)->kid()],
            array_column($published['keys'], 'kid'),
            'The active key, then the retired one.',
        );
        self::assertSame(new LocalHsm(5)->kid(), $idToken['header']['kid'] ?? null);
    }

    public function testAKeyTheServerNeverHoldsIsCertifiedThroughItsProvider(): void
    {
        $this->bootCustom();

        $published = self::json($this->get('/oidc/jwks.json'))['keys'];

        self::assertIsArray($published);
        self::assertIsArray($published[0]);
        self::assertIsArray($published[1]);
        self::assertSame(new LocalHsm(5)->kid(), $published[0]['kid']);
        $der = self::assertCertifiesItsKey($published[0]);
        self::assertArrayNotHasKey('x5c', $published[1], 'A retired key signs nothing, its certificate included.');
        self::assertSame(1, (int) TestStorage::database()->fetchValue(
            'SELECT count(*) FROM oidc_signing_key_certificates WHERE kid = :kid AND certificate = :certificate',
            ['kid' => new LocalHsm(5)->kid(), 'certificate' => base64_encode($der)],
        ), 'Kept, so serving the JWKS calls the provider once.');
    }

    public function testANamedNextKeyIsPublishedAfterTheActiveOneCertifiedAndSignsNoToken(): void
    {
        $this->bootCustom(['CLAVIA_SIGNING_NEXT_KEY_REF' => 'local:7']);
        $this->user();
        $this->publicClient();

        $published = self::json($this->get('/oidc/jwks.json'))['keys'];
        $tokens = $this->completeFlow('openid');
        $idToken = $this->verifiedIdToken($tokens['id_token'] ?? null);

        self::assertIsArray($published);
        self::assertSame(
            [new LocalHsm(5)->kid(), new LocalHsm(7)->kid(), new LocalHsm(6)->kid()],
            array_column($published, 'kid'),
            'The active key, the next one, then the retired one.',
        );
        self::assertIsArray($published[1]);
        self::assertCertifiesItsKey($published[1]);
        self::assertSame(new LocalHsm(5)->kid(), $idToken['header']['kid'] ?? null, 'The next key signs no token.');
    }

    public function testANextKeyIsCheckedLikeTheActiveOne(): void
    {
        $this->boot([
            'CLAVIA_SIGNING_BACKEND' => 'aws-kms',
            'CLAVIA_SIGNING_KEY_REF' => 'arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab',
            'CLAVIA_SIGNING_NEXT_KEY_REF' => 'alias/next',
        ]);

        self::assertStringContainsString('an alias can be repointed', $this->refusalOf(TokenSigner::class));
    }

    /** docs/design/multi-tenancy.md §2: the provider keeps the system tenant's keys alone (#495). */
    public function testTheProviderKeepsTheSystemTenantsKeysAndEveryOtherTenantKeepsItsOwnHere(): void
    {
        $this->bootCustom();
        $acme = Tenant::create(
            TenantSlug::fromString('acme'),
            TenantName::fromString('Acme'),
            new FrozenClock(),
            new SeededRandomSource(495),
        );
        new PhpDbTenantRepository(TestStorage::database())->add($acme);
        /** @var SigningKeyStore $store */
        $store = $this->container()->get(SigningKeyStore::class);
        /** @var TenantScope $scope */
        $scope = $this->container()->get(TenantScope::class);
        /** @var GenerateSigningKey $generate */
        $generate = $this->container()->get(GenerateSigningKey::class);

        try {
            $this->inSystemTenant($store->all(...));
            self::fail('The provider\'s keys were managed here.');
        } catch (KeysAtTheProvider $refused) {
            self::assertStringContainsString('keeps its keys at the provider', $refused->getMessage());
        }

        $scope->within($acme->identity(), static fn (): mixed => $generate());
        self::assertCount(2, $scope->within($acme->identity(), $store->all(...)), 'Its active and next keys.');
        $kids = fn (string $host): array => array_column(
            (array) self::json($this->get('/oidc/jwks.json', host: $host))['keys'],
            'kid',
        );
        $acmes = $kids('auth.acme.clavia.test');
        self::assertNotSame([], $acmes);
        self::assertSame([], array_values(array_intersect($acmes, $kids(self::AUTH_HOST))));
    }

    public function testSeedingADevelopmentSetupLeavesTheProvidersKeysAlone(): void
    {
        $this->bootCustom();

        /** @var SeedDevelopmentData $seed */
        $seed = $this->container()->get(SeedDevelopmentData::class);
        $seeded = $seed('dev@example.test', 'correct horse battery', 'https://app.test/callback');

        self::assertNull($seeded->signingKeyId);
        self::assertFalse($seeded->signingKeyCreated);
    }

    /** @param array<string, string> $more */
    private function bootCustom(array $more = []): void
    {
        $this->boot([
            'CLAVIA_SIGNING_BACKEND' => self::CUSTOM,
            'CLAVIA_SIGNING_KEY_REF' => 'local:5',
            'CLAVIA_SIGNING_RETIRED_KEY_REFS' => 'local:6',
            'CLAVIA_DEV_AUTOLOGIN_EMAIL' => self::TEST_USER_EMAIL,
            ...$more,
        ]);
    }

    /** What the container said when it refused to build `$service`. */
    private function refusalOf(string $service): string
    {
        try {
            $this->container()->get($service);
        } catch (ServiceNotCreatedException $refusal) {
            $cause = $refusal->getPrevious();
            self::assertInstanceOf(InvalidSettings::class, $cause);

            return $cause->getMessage();
        }

        self::fail(sprintf('%s was built.', $service));
    }
}
