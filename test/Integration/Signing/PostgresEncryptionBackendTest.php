<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Integration\Signing;

use Clavia\Adapter\Secondary\Crypto\AesGcmSecretCipher;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PhpDbTransactionManager;
use Clavia\Adapter\Secondary\Signing\Postgres\PostgresEncryptionKeys;
use Clavia\Adapter\Secondary\Signing\Postgres\PostgresEncryptionKeyStore;
use Clavia\Adapter\Secondary\System\SystemRandomSource;
use Clavia\Application\Port\DecryptionFailed;
use Clavia\Application\Port\EncryptionKeys;
use Clavia\Application\Port\EncryptionKeyStore;
use Clavia\Domain\Oidc\EncryptionKey;
use ClaviaTest\Support\ClientEncryption;
use ClaviaTest\Support\Contract\EncryptionBackendContract;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\IntegrationTestCase;
use ClaviaTest\Support\TestEnvironment;
use ClaviaTest\Support\TestStorage;
use LogicException;
use PDOException;
use PHPUnit\Framework\Attributes\Test;
use Throwable;

/**
 * The `postgres` encryption keys against a real database: the backend contract, and what only this backend has: RSA
 * 3072 keys whose private half is sealed in its own row, under its own `kid`, and one active and one next key at most,
 * whatever the code does.
 */
final class PostgresEncryptionBackendTest extends IntegrationTestCase
{
    use EncryptionBackendContract;

    private FrozenClock $clock;
    private AesGcmSecretCipher $cipher;
    private PostgresEncryptionKeyStore $store;
    private PostgresEncryptionKeys $keys;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->clock = new FrozenClock();
        $this->cipher = new AesGcmSecretCipher(TestEnvironment::SECRET_ENCRYPTION_KEY, new SystemRandomSource());
        $this->store = new PostgresEncryptionKeyStore(TestStorage::database(), $this->cipher);
        $this->keys = new PostgresEncryptionKeys(TestStorage::database(), $this->cipher, $this->clock);
    }

    #[\Override]
    protected function store(): EncryptionKeyStore
    {
        return $this->store;
    }

    #[\Override]
    protected function keys(): EncryptionKeys
    {
        return $this->keys;
    }

    #[\Override]
    protected function clock(): FrozenClock
    {
        return $this->clock;
    }

    #[\Override]
    protected function transactional(callable $work): mixed
    {
        return new PhpDbTransactionManager(TestStorage::database())->transactional($work);
    }

    #[Test]
    public function keysAreRsa3072AndTheirPrivateHalfIsSealed(): void
    {
        $key = $this->transactional(fn (): EncryptionKey => $this->store->create($this->clock->now()));

        self::assertSame(3072, $key->publicJwk->bits());
        $sealed = TestStorage::database()->fetchValue(
            'SELECT private_key_encrypted FROM oidc_encryption_keys WHERE kid = :kid',
            ['kid' => $key->kid()],
        );
        self::assertIsString($sealed);
        self::assertStringNotContainsString('PRIVATE KEY', $sealed);
        self::assertStringContainsString(
            'PRIVATE KEY',
            $this->cipher->decrypt($sealed, 'encryption-key:' . $key->kid()),
        );
    }

    #[Test]
    public function aSealedKeyMovedOntoAnotherRowDoesNotOpen(): void
    {
        [$active, $next] = $this->transactional(fn (): array => [
            $this->store->create($this->clock->now()),
            $this->store->prepare($this->clock->now()),
        ]);
        $encrypted = ClientEncryption::encryptTo($active->publicJwk, 'content-key');
        TestStorage::database()->execute(
            'UPDATE oidc_encryption_keys SET private_key_encrypted = '
            . '(SELECT private_key_encrypted FROM oidc_encryption_keys WHERE kid = :from) WHERE kid = :to',
            ['from' => $active->kid(), 'to' => $next->kid()],
        );

        $this->expectException(DecryptionFailed::class);
        $this->keys->decryptKey($next->kid(), $encrypted);
    }

    #[Test]
    public function theDatabaseRefusesASecondActiveOrNextKey(): void
    {
        $this->transactional(function (): void {
            $this->store->create($this->clock->now());
            $this->store->prepare($this->clock->now());
        });

        foreach (['create', 'prepare'] as $make) {
            try {
                $this->transactional(function () use ($make): void {
                    $make === 'create'
                        ? $this->store->create($this->clock->now())
                        : $this->store->prepare($this->clock->now());
                });
                self::fail('A second key was written by ' . $make . '.');
            } catch (Throwable $refused) {
                self::assertInstanceOf(PDOException::class, $refused->getPrevious() ?? $refused, $make);
            }
        }
        self::assertCount(2, $this->store->all());
    }

    #[Test]
    public function aKeyIsLockedOnlyInsideATransaction(): void
    {
        $this->expectException(LogicException::class);
        $this->store->lockActive();
    }
}
