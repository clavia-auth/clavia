<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Application\Port\DecryptionFailed;
use Clavia\Application\Port\EncryptionKeys;
use Clavia\Application\Port\EncryptionKeyStore;
use Clavia\Domain\Oidc\EncryptionJwk;
use Clavia\Domain\Oidc\EncryptionKey;
use Clavia\Domain\Oidc\EncryptionKeyStatus;
use ClaviaTest\Support\ClientEncryption;
use ClaviaTest\Support\Fake\FrozenClock;
use PHPUnit\Framework\Attributes\Test;

/**
 * The encryption keys, every backend that makes its own alike (docs/design/encrypted-request-objects.md §4, §8): the
 * active and next keys published, active first, and nothing else; a content key encrypted to a published key with
 * RSA-OAEP-256 comes back; a retired key leaves the JWKS and still decrypts until its grace ends, then never; an
 * unknown key, another padding or a forged ciphertext is one refusal.
 */
trait EncryptionBackendContract
{
    abstract protected function store(): EncryptionKeyStore;

    abstract protected function keys(): EncryptionKeys;

    abstract protected function clock(): FrozenClock;

    /**
     * @template T
     * @param callable(): T $work
     * @return T
     */
    abstract protected function transactional(callable $work): mixed;

    #[Test]
    public function nothingIsPublishedBeforeAKeyIsMade(): void
    {
        self::assertSame([], $this->keys()->publicKeys());
        self::assertSame([], $this->store()->all());
    }

    #[Test]
    public function theActiveAndNextKeysArePublishedActiveFirst(): void
    {
        [$active, $next] = $this->transactional(fn (): array => [
            $this->store()->create($this->clock()->now()),
            $this->store()->prepare($this->clock()->now()),
        ]);

        $published = $this->keys()->publicKeys();

        self::assertSame([$active->kid(), $next->kid()], array_map(
            static fn (EncryptionJwk $jwk): string => $jwk->kid,
            $published,
        ));
        foreach ($published as $jwk) {
            self::assertGreaterThanOrEqual(2048, $jwk->bits());
            self::assertSame(['kty', 'use', 'alg', 'kid', 'n', 'e'], array_keys($jwk->toArray()), 'Public only.');
        }
    }

    #[Test]
    public function aContentKeyEncryptedToAPublishedKeyDecrypts(): void
    {
        [$active, $next] = $this->transactional(fn (): array => [
            $this->store()->create($this->clock()->now()),
            $this->store()->prepare($this->clock()->now()),
        ]);
        $contentKey = random_bytes(32);

        foreach ([$active, $next] as $key) {
            self::assertSame(
                $contentKey,
                $this->keys()->decryptKey($key->kid(), self::encryptedTo($key, $contentKey)),
                $key->status()->value,
            );
        }
    }

    #[Test]
    public function aRetiredKeyLeavesTheJwksAndDecryptsUntilItsGraceEnds(): void
    {
        $active = $this->transactional(function (): EncryptionKey {
            $key = $this->store()->create($this->clock()->now());
            $this->store()->prepare($this->clock()->now());

            return $key;
        });
        $encrypted = self::encryptedTo($active, 'content-key');
        $this->transactional(function (): void {
            $outgoing = $this->store()->lockActive();
            $incoming = $this->store()->lockNext();
            self::assertNotNull($outgoing);
            self::assertNotNull($incoming);
            $outgoing->retire($this->clock()->now(), 3600);
            $this->store()->save($outgoing);
            $incoming->promote($this->clock()->now());
            $this->store()->save($incoming);
        });

        self::assertNotContains($active->kid(), array_map(
            static fn (EncryptionJwk $jwk): string => $jwk->kid,
            $this->keys()->publicKeys(),
        ));
        self::assertSame('content-key', $this->keys()->decryptKey($active->kid(), $encrypted));
        $all = $this->store()->all();
        self::assertSame(
            [EncryptionKeyStatus::Active, EncryptionKeyStatus::Retired],
            array_map(static fn (EncryptionKey $key): EncryptionKeyStatus => $key->status(), $all),
        );

        $this->clock()->advance(3600);

        $this->expectException(DecryptionFailed::class);
        $this->keys()->decryptKey($active->kid(), $encrypted);
    }

    #[Test]
    public function anUnknownKeyAnotherPaddingOrAForgedCiphertextIsRefused(): void
    {
        $active = $this->transactional(fn (): EncryptionKey => $this->store()->create($this->clock()->now()));
        $pkcs1 = ClientEncryption::encryptWithPkcs1To($active->publicJwk, 'content-key');
        $sha1 = ClientEncryption::encryptTo($active->publicJwk, 'content-key', 'sha1');
        $refused = 0;
        foreach (
            [
                ['unknown', self::encryptedTo($active, 'content-key')],
                [$active->kid(), $pkcs1],
                [$active->kid(), $sha1],
                [$active->kid(), random_bytes(256)],
                [$active->kid(), ''],
            ] as [$kid, $encrypted]
        ) {
            try {
                $this->keys()->decryptKey($kid, $encrypted);
            } catch (DecryptionFailed) {
                ++$refused;
            }
        }

        self::assertSame(5, $refused);
    }

    #[Test]
    public function keysAreListedNextThenActiveThenRetiredNewestFirst(): void
    {
        $first = $this->transactional(fn (): EncryptionKey => $this->store()->create($this->clock()->now()));
        $this->clock()->advance(60);
        $second = $this->transactional(function (): EncryptionKey {
            $outgoing = $this->store()->lockActive();
            self::assertNotNull($outgoing);
            $outgoing->retire($this->clock()->now(), 60);
            $this->store()->save($outgoing);

            return $this->store()->create($this->clock()->now());
        });
        $this->clock()->advance(60);
        $next = $this->transactional(fn (): EncryptionKey => $this->store()->prepare($this->clock()->now()));

        self::assertSame(
            [$next->kid(), $second->kid(), $first->kid()],
            array_map(static fn (EncryptionKey $key): string => $key->kid(), $this->store()->all()),
        );
    }

    private static function encryptedTo(EncryptionKey $key, string $contentKey): string
    {
        return ClientEncryption::encryptTo($key->publicJwk, $contentKey);
    }
}
