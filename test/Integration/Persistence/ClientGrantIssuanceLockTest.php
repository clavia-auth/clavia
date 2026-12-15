<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Integration\Persistence;

use Clavia\Adapter\Secondary\Persistence\PhpDb\Database;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PhpDbAccessTokenRepository;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PhpDbClientGrantRepository;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PhpDbClientRepository;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PhpDbResourceServerRepository;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PhpDbTransactionManager;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PostgresUrl;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAuthMethod;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Client\ClientType;
use Clavia\Domain\Client\GrantType;
use Clavia\Domain\OAuth2\AccessToken;
use Clavia\Domain\OAuth2\AccessTokenId;
use Clavia\Domain\ResourceServer\ClientGrant;
use Clavia\Domain\ResourceServer\Permission;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerId;
use Clavia\Domain\ResourceServer\SubjectType;
use Clavia\Domain\Shared\Audience;
use Clavia\Domain\Shared\Digest;
use Clavia\Domain\Shared\ScopeSet;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\IntegrationTestCase;
use ClaviaTest\Support\TestEnvironment;
use ClaviaTest\Support\TestStorage;
use DateTimeImmutable;
use LogicException;
use PDOException;
use Throwable;

/**
 * Issuing a token under a client grant and writing that grant are serialised on its row
 * (docs/design/client-grants.md §7.3, #343): each session here is a PHP-FPM worker of its own, and a
 * short `lock_timeout` shows where one waits for the other.
 */
final class ClientGrantIssuanceLockTest extends IntegrationTestCase
{
    private const string AUDIENCE = 'https://reports.example/api/';

    private Database $other;

    private ClientId $client;

    private ResourceServer $api;

    private DateTimeImmutable $now;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $database = TestStorage::database();
        $this->now = new DateTimeImmutable('2026-01-15T10:00:00Z');
        $this->client = ClientId::fromString('reporting-job');
        new PhpDbClientRepository($database, new PhpDbTransactionManager($database))->save(Client::register(
            $this->client,
            'Reporting job',
            ClientType::Confidential,
            ClientAuthMethod::ClientSecretBasic,
            '$hash$',
            [],
            [GrantType::ClientCredentials],
            [],
            $this->now,
        ));
        $this->api = ResourceServer::register(
            ResourceServerId::fromString('rs_reports000000000'),
            Audience::fromString(self::AUDIENCE),
            'Reports',
            [Permission::of('reports:read'), Permission::of('reports:write')],
            $this->now,
        );
        new PhpDbResourceServerRepository($database, new PhpDbTransactionManager($database))->save($this->api);
        self::grants($database)->save($this->grant('reports:read reports:write'));
        $this->other = Database::application(PostgresUrl::parse(TestEnvironment::databaseUrl()), TestStorage::scope());
    }

    #[\Override]
    protected function tearDown(): void
    {
        foreach ([TestStorage::database(), $this->other] as $database) {
            if ($database->inTransaction()) {
                $database->rollBack();
            }
        }
        parent::tearDown();
    }

    public function testAGrantIsOnlyLockedForIssuanceInsideATransaction(): void
    {
        $this->expectException(LogicException::class);

        self::grants(TestStorage::database())->lockForIssuance($this->client, $this->api->id, SubjectType::Client);
    }

    public function testATokenBeingIssuedHoldsOffANarrowingWhichThenRevokesIt(): void
    {
        // The token endpoint locks the grant and stores its token, not yet committed…
        $issuing = TestStorage::database();
        $issuing->beginTransaction();
        $held = self::grants($issuing)->lockForIssuance($this->client, $this->api->id, SubjectType::Client);
        self::assertSame('reports:read reports:write', $held?->scopes->toString());
        new PhpDbAccessTokenRepository($issuing)->add($this->token('in-flight'));

        // …so a narrowing and a removal wait for it rather than revoke around it.
        foreach (
            [
                fn (): mixed => self::grants($this->other)->save($this->grant('reports:write')),
                fn (): mixed => self::grants($this->other)
                    ->remove($this->client, $this->api->id, SubjectType::Client),
            ] as $write
        ) {
            $this->other->beginTransaction();
            $this->other->execute("SET LOCAL lock_timeout = '200ms'");
            try {
                $write();
                self::fail('A grant was written while a token was being issued under it.');
            } catch (Throwable $waiting) {
                self::assertSame('55P03', self::sqlState($waiting), 'expected lock_not_available');
            }
            $this->other->rollBack();
        }

        $issuing->commit();

        // Once the token is stored, the narrowing goes ahead, and its revocation sees the token.
        $this->other->beginTransaction();
        self::grants($this->other)->save($this->grant('reports:write'));
        $revoked = new PhpDbAccessTokenRepository($this->other)->revokeIssuedToClient(
            $this->client,
            $this->api->identifier,
            $this->now->modify('+1 second'),
        );
        $this->other->commit();

        self::assertSame(1, $revoked);
        self::assertTrue(
            new PhpDbAccessTokenRepository(TestStorage::database())
                ->findByDigest(Digest::of('in-flight'))
                ?->isRevoked(),
        );
    }

    public function testANarrowingInProgressHoldsOffIssuanceWhichThenReadsTheNewGrant(): void
    {
        $this->other->beginTransaction();
        self::grants($this->other)->save($this->grant('reports:write'));

        $issuing = TestStorage::database();
        $issuing->beginTransaction();
        $issuing->execute("SET LOCAL lock_timeout = '200ms'");
        try {
            self::grants($issuing)->lockForIssuance($this->client, $this->api->id, SubjectType::Client);
            self::fail('A token was issued under a grant being written.');
        } catch (Throwable $waiting) {
            self::assertSame('55P03', self::sqlState($waiting), 'expected lock_not_available');
        }
        $issuing->rollBack();

        $this->other->commit();

        $issuing->beginTransaction();
        $held = self::grants($issuing)->lockForIssuance($this->client, $this->api->id, SubjectType::Client);
        $issuing->rollBack();
        self::assertSame('reports:write', $held?->scopes->toString());
    }

    public function testTokensIssuedUnderOneGrantAtOnceDoNotWaitForEachOther(): void
    {
        $first = TestStorage::database();
        $first->beginTransaction();
        self::grants($first)->lockForIssuance($this->client, $this->api->id, SubjectType::Client);

        $this->other->beginTransaction();
        $this->other->execute("SET LOCAL lock_timeout = '200ms'");
        $second = self::grants($this->other)->lockForIssuance($this->client, $this->api->id, SubjectType::Client);
        $this->other->rollBack();
        $first->rollBack();

        self::assertSame('reports:read reports:write', $second?->scopes->toString(), 'A shared lock.');
    }

    private static function grants(Database $database): PhpDbClientGrantRepository
    {
        return new PhpDbClientGrantRepository($database);
    }

    private function grant(string $scopes): ClientGrant
    {
        return ClientGrant::grant($this->client, $this->api, ScopeSet::fromString($scopes), $this->now);
    }

    private function token(string $value): AccessToken
    {
        return AccessToken::issueToClient(
            AccessTokenId::generate(new SeededRandomSource(crc32($value))),
            Digest::of($value),
            $this->client,
            $this->api->identifier,
            ScopeSet::fromString('reports:read'),
            $this->now,
            3600,
        );
    }

    private static function sqlState(Throwable $failure): ?string
    {
        for ($cause = $failure; $cause !== null; $cause = $cause->getPrevious()) {
            if ($cause instanceof PDOException) {
                return (string) $cause->getCode();
            }
        }

        return null;
    }
}
