<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Application\Port\DecryptionFailed;
use Clavia\Application\Port\EncryptionKeys;
use Clavia\Application\Port\EncryptionKeyStore;
use Clavia\Domain\Oidc\EncryptionJwk;
use Clavia\Domain\Oidc\EncryptionKey;
use Clavia\Domain\Oidc\EncryptionKeyStatus;
use Clavia\Domain\Shared\Clock;
use ClaviaTest\Support\TestSigningKeys;
use DateTimeImmutable;
use LogicException;

/**
 * An in-memory encryption key backend: the store and the keys together, as the `postgres` backend is, with real RSA
 * keys (from {@see TestSigningKeys}' pool, at indices of their own) so that what a test encrypts decrypts. It keeps the
 * backend's rules: at most one active key and one next key, the active and next keys published, a retired key
 * decrypting until its grace ends.
 */
final class InMemoryEncryptionKeys implements EncryptionKeyStore, EncryptionKeys
{
    use TenantPartitioned;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['keys'];

    /** Where this double's keys start in the shared pool: apart from the signing keys tests use. */
    private const int POOL_OFFSET = 900;

    /** @var array<string, array{key: EncryptionKey, pem: string}> By kid, in creation order. */
    private array $keys = [];

    private int $made = 0;

    public function __construct(private readonly Clock $clock)
    {
    }

    #[\Override]
    public function create(DateTimeImmutable $now): EncryptionKey
    {
        $this->partition();
        if ($this->find(EncryptionKeyStatus::Active) !== null) {
            throw new LogicException('A second active encryption key: retire the first one before creating one.');
        }

        return $this->add(static fn (EncryptionJwk $jwk): EncryptionKey => EncryptionKey::activate($jwk, $now));
    }

    #[\Override]
    public function prepare(DateTimeImmutable $now): EncryptionKey
    {
        $this->partition();
        if ($this->find(EncryptionKeyStatus::Next) !== null) {
            throw new LogicException('A second next encryption key: promote the first one before preparing one.');
        }

        return $this->add(static fn (EncryptionJwk $jwk): EncryptionKey => EncryptionKey::prepare($jwk, $now));
    }

    #[\Override]
    public function lockActive(): ?EncryptionKey
    {
        $this->partition();
        return $this->find(EncryptionKeyStatus::Active);
    }

    #[\Override]
    public function lockNext(): ?EncryptionKey
    {
        $this->partition();
        return $this->find(EncryptionKeyStatus::Next);
    }

    #[\Override]
    public function save(EncryptionKey $key): void
    {
        $this->partition();
        if (! isset($this->keys[$key->kid()])) {
            throw new LogicException('Saving an encryption key that was never created.');
        }
        $status = $key->status();
        foreach ($this->keys as $kid => $kept) {
            $other = $kid !== $key->kid();
            if ($other && $status !== EncryptionKeyStatus::Retired && $kept['key']->status() === $status) {
                throw new LogicException(sprintf('A second %s encryption key.', $status->value));
            }
        }
        $this->keys[$key->kid()]['key'] = clone $key;
    }

    #[\Override]
    public function all(): array
    {
        $this->partition();
        $order = [EncryptionKeyStatus::Next->value => 0, EncryptionKeyStatus::Active->value => 1];
        $keys = array_reverse(array_values(array_map(
            static fn (array $kept): EncryptionKey => clone $kept['key'],
            $this->keys,
        )));
        usort(
            $keys,
            static fn (EncryptionKey $a, EncryptionKey $b): int
                => ($order[$a->status()->value] ?? 2) <=> ($order[$b->status()->value] ?? 2),
        );

        return $keys;
    }

    #[\Override]
    public function publicKeys(): array
    {
        $this->partition();
        $published = [];
        foreach ([EncryptionKeyStatus::Active, EncryptionKeyStatus::Next] as $status) {
            $key = $this->find($status);
            if ($key !== null) {
                $published[] = $key->publicJwk;
            }
        }

        return $published;
    }

    #[\Override]
    public function decryptKey(string $kid, string $encryptedKey): string
    {
        $this->partition();
        $kept = $this->keys[$kid] ?? null;
        if ($kept === null || ! $kept['key']->decryptsAt($this->clock->now())) {
            throw new DecryptionFailed('The content key does not decrypt.');
        }
        if (
            ! openssl_private_decrypt($encryptedKey, $decrypted, $kept['pem'], OPENSSL_PKCS1_OAEP_PADDING, 'sha256')
            || $decrypted === ''
        ) {
            throw new DecryptionFailed('The content key does not decrypt.');
        }

        return $decrypted;
    }

    /**
     * @param \Closure(EncryptionJwk): EncryptionKey $describe
     */
    private function add(\Closure $describe): EncryptionKey
    {
        $pem = TestSigningKeys::pem(self::POOL_OFFSET + $this->made++);
        $private = openssl_pkey_get_private($pem);
        $details = $private === false ? false : openssl_pkey_get_details($private);
        /** @var array{rsa: array{n: string, e: string}} $details */
        $key = $describe(EncryptionJwk::rsa($details['rsa']['n'], $details['rsa']['e']));
        $this->keys[$key->kid()] = ['key' => clone $key, 'pem' => $pem];

        return $key;
    }

    private function find(EncryptionKeyStatus $status): ?EncryptionKey
    {
        foreach ($this->keys as $kept) {
            if ($kept['key']->status() === $status) {
                return clone $kept['key'];
            }
        }

        return null;
    }
}
