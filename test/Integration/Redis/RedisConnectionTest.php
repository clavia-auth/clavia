<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Integration\Redis;

use Clavia\Adapter\Secondary\Redis\Keys;
use Clavia\Adapter\Secondary\Redis\RedisConnection;
use Clavia\Application\Tenancy\NoTenantInScope;
use Clavia\Domain\Tenancy\TenantId;
use Clavia\Domain\Tenancy\TenantIdentity;
use Clavia\Domain\Tenancy\TenantSlug;
use ClaviaTest\Support\IntegrationTestCase;
use ClaviaTest\Support\TestEnvironment;
use ClaviaTest\Support\TestStorage;
use ClaviaTest\Support\TestTenancy;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;

final class RedisConnectionTest extends IntegrationTestCase
{
    public function testItConnectsToTheDatabaseTheUrlNames(): void
    {
        $client = new RedisConnection(TestEnvironment::redisUrl())->client();
        $client->set('probe', 'in-database-1');

        // The same server, database 0: the key is not there.
        $urlOfDatabaseZero = (string) preg_replace('#/\d+$#', '/0', TestEnvironment::redisUrl());
        $databaseZero = new RedisConnection($urlOfDatabaseZero)->client();

        self::assertSame('in-database-1', $client->get('probe'));
        self::assertFalse($databaseZero->get('probe'));
    }

    public function testTheClientIsOpenedOnceAndReused(): void
    {
        $connection = new RedisConnection(TestEnvironment::redisUrl());

        self::assertSame($connection->client(), $connection->client());
    }

    public function testBuildingItOpensNoConnection(): void
    {
        $unreachable = new RedisConnection('redis://127.0.0.1:1/1');

        $this->expectException(\RedisException::class);

        $unreachable->client();
    }

    public function testWhatIsStoredExpiresOnItsOwn(): void
    {
        $this->redis()->setex(self::keys()->forSecret('session', 'cookie-value'), 60, 'payload');

        $ttl = $this->redis()->ttl(self::keys()->forSecret('session', 'cookie-value'));

        self::assertGreaterThan(0, $ttl);
        self::assertLessThanOrEqual(60, $ttl);
    }

    public function testEachTestStartsWithAnEmptyDatabase(): void
    {
        self::assertSame(0, $this->redis()->dbSize());
    }

    public function testASecretNeverAppearsInAKey(): void
    {
        $keys = new Keys(TestStorage::scope());
        $key = $keys->forSecret('session', 'the-cookie-value');

        self::assertMatchesRegularExpression('/^session:' . TenantId::SYSTEM . ':[0-9a-f]{64}$/D', $key);
        self::assertStringNotContainsString('the-cookie-value', $key);
        self::assertSame($key, $keys->forSecret('session', 'the-cookie-value'));
        self::assertNotSame($key, $keys->forSecret('login-state', 'the-cookie-value'));
        $instanceWide = Keys::instanceWide('login-attempts', 'a');
        self::assertMatchesRegularExpression('/^login-attempts:[0-9a-f]{64}$/D', $instanceWide);
    }

    public function testAnIdentifierThatIsNotASecretIsKeptReadable(): void
    {
        self::assertSame(
            'user-sessions:' . TenantId::SYSTEM . ':42',
            self::keys()->forIdentifier('user-sessions', '42'),
        );
        self::assertSame('metrics:requests', Keys::instanceWideIdentifier('metrics', 'requests'));
    }

    /**
     * docs/design/multi-tenancy.md §2, *Redis*: a tenant's state is found in its tenant alone, and outside a
     * scope no key is built.
     */
    public function testATenantsKeysAreItsOwn(): void
    {
        $scope = TestTenancy::scope();
        $keys = new Keys($scope);
        $acme = TenantIdentity::of(
            TenantId::fromString('6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b'),
            TenantSlug::fromString('acme'),
        );
        $of = static fn (): string => $keys->forSecret('session', 'the-cookie-value');

        self::assertNotSame($scope->within(TenantIdentity::system(), $of), $scope->within($acme, $of));
        $this->expectException(NoTenantInScope::class);
        $of();
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function urlsThatAreNotRedis(): iterable
    {
        yield 'another scheme' => ['http://localhost:6379/1'];
        yield 'no host' => ['redis:///1'];
        yield 'a database name' => ['redis://localhost:6379/sessions'];
        yield 'not a URL' => ['localhost'];
    }

    #[DataProvider('urlsThatAreNotRedis')]
    public function testAMalformedUrlIsRefused(string $url): void
    {
        $this->expectException(InvalidArgumentException::class);

        new RedisConnection($url)->client();
    }

    /** The keys of the tenant the test runs in: the system tenant's. */
    private static function keys(): Keys
    {
        return new Keys(TestStorage::scope());
    }
}
