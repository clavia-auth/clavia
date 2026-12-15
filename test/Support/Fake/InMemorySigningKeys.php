<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Application\Port\NoActiveSigningKey;
use Clavia\Application\Port\SigningFailed;
use Clavia\Application\Port\SigningKeyReference;
use Clavia\Application\Port\SigningKeyStore;
use Clavia\Application\Port\TokenSigner;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Oidc\SigningKey;
use Clavia\Domain\Oidc\SigningKeyStatus;
use Clavia\Domain\Shared\Clock;
use ClaviaTest\Support\TestSigningKeys;
use DateTimeImmutable;
use LogicException;

/**
 * An in-memory signing backend: the key store and the signer together, as the
 * `postgres` backend is, with real RSA keys from {@see TestSigningKeys} so that what it
 * signs verifies.
 *
 * It keeps the backend's rules: at most one active key and one next key, only the active
 * key signs a token, the next key signs only its certificate (a DER `SEQUENCE`), and only
 * published keys are listed in the JWKS.
 */
final class InMemorySigningKeys implements SigningKeyStore, TokenSigner
{
    use TenantPartitioned;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['keys'];

    /** @var array<string, array{key: SigningKey, index: int}> By kid, in creation order. */
    private array $keys = [];

    private int $next = 0;

    public function __construct(private readonly Clock $clock)
    {
    }

    #[\Override]
    public function create(SigningAlgorithm $algorithm, DateTimeImmutable $now): SigningKey
    {
        $this->partition();
        if ($this->find(SigningKeyStatus::Active) !== null) {
            throw new LogicException('A second active signing key: retire the first one before creating one.');
        }

        return $this->add(static fn (int $index): SigningKey => SigningKey::activate(
            TestSigningKeys::publicJwk($index, $algorithm),
            $now,
        ));
    }

    #[\Override]
    public function prepare(SigningAlgorithm $algorithm, DateTimeImmutable $now): SigningKey
    {
        $this->partition();
        if ($this->find(SigningKeyStatus::Next) !== null) {
            throw new LogicException('A second next signing key: promote the first one before preparing one.');
        }

        return $this->add(static fn (int $index): SigningKey => SigningKey::prepare(
            TestSigningKeys::publicJwk($index, $algorithm),
            $now,
        ));
    }

    #[\Override]
    public function lockActive(): ?SigningKey
    {
        $this->partition();
        $active = $this->find(SigningKeyStatus::Active);

        return $active === null ? null : clone $active;
    }

    #[\Override]
    public function lockNext(): ?SigningKey
    {
        $this->partition();
        $next = $this->find(SigningKeyStatus::Next);

        return $next === null ? null : clone $next;
    }

    #[\Override]
    public function lockByKid(string $kid): ?SigningKey
    {
        $this->partition();
        $entry = $this->keys[$kid] ?? null;

        return $entry === null ? null : clone $entry['key'];
    }

    #[\Override]
    public function save(SigningKey $key): void
    {
        $this->partition();
        if (! isset($this->keys[$key->kid()])) {
            return;
        }
        $other = $this->find($key->status());
        if (
            in_array($key->status(), [SigningKeyStatus::Active, SigningKeyStatus::Next], true)
            && $other !== null
            && $other->kid() !== $key->kid()
        ) {
            throw new LogicException(sprintf('A second %s signing key.', $key->status()->value));
        }
        $this->keys[$key->kid()]['key'] = clone $key;
    }

    #[\Override]
    public function all(): array
    {
        $this->partition();
        $keys = array_reverse(
            array_map(static fn (array $entry): SigningKey => clone $entry['key'], array_values($this->keys)),
        );
        // Stable: among keys of the same standing, the newest stays first.
        usort($keys, static fn (SigningKey $a, SigningKey $b): int => self::rank($a) <=> self::rank($b));

        return $keys;
    }

    #[\Override]
    public function activeKey(): SigningKeyReference
    {
        $this->partition();
        $active = $this->find(SigningKeyStatus::Active) ?? throw NoActiveSigningKey::create();

        return new SigningKeyReference($active->kid(), $active->algorithm());
    }

    #[\Override]
    public function nextKey(): ?SigningKeyReference
    {
        $this->partition();
        $next = $this->find(SigningKeyStatus::Next);

        return $next === null ? null : new SigningKeyReference($next->kid(), $next->algorithm());
    }

    #[\Override]
    public function sign(SigningKeyReference $key, string $signingInput): string
    {
        $this->partition();
        return $this->signWith($key, [SigningKeyStatus::Active], $signingInput);
    }

    #[\Override]
    public function signCertificate(SigningKeyReference $key, string $tbsCertificate): string
    {
        $this->partition();
        if ($tbsCertificate === '' || $tbsCertificate[0] !== "\x30") {
            throw new SigningFailed('Only a DER SEQUENCE, a TBSCertificate, is signed this way.');
        }

        return $this->signWith($key, [SigningKeyStatus::Active, SigningKeyStatus::Next], $tbsCertificate);
    }

    #[\Override]
    public function publicKeys(): array
    {
        $this->partition();
        $now = $this->clock->now();
        $keys = $this->all();
        // The JWKS's order: the active key first, then the next key, then the retired ones.
        usort($keys, static fn (SigningKey $a, SigningKey $b): int => $b->isActive() <=> $a->isActive());

        $published = [];
        foreach ($keys as $key) {
            if ($key->isPublishedAt($now)) {
                $published[] = $key->publicJwk;
            }
        }

        return $published;
    }

    /**
     * @param list<SigningKeyStatus> $statuses
     *
     * @return non-empty-string
     */
    private function signWith(SigningKeyReference $key, array $statuses, string $input): string
    {
        $entry = $this->keys[$key->kid] ?? null;
        if (
            $entry === null
            || ! in_array($entry['key']->status(), $statuses, true)
            || $entry['key']->algorithm() !== $key->algorithm
        ) {
            throw new SigningFailed(sprintf('Signing key %s may not sign this.', $key->kid));
        }

        openssl_sign($input, $signature, TestSigningKeys::privateKey($entry['index']), OPENSSL_ALGO_SHA256);
        assert($signature !== '');

        return $signature;
    }

    /** @param \Closure(int): SigningKey $make */
    private function add(\Closure $make): SigningKey
    {
        $index = $this->next++;
        $key = $make($index);
        $this->keys[$key->kid()] = ['key' => clone $key, 'index' => $index];

        return $key;
    }

    private function find(SigningKeyStatus $status): ?SigningKey
    {
        foreach ($this->keys as $entry) {
            if ($entry['key']->status() === $status) {
                return $entry['key'];
            }
        }

        return null;
    }

    private static function rank(SigningKey $key): int
    {
        return match ($key->status()) {
            SigningKeyStatus::Next => 0,
            SigningKeyStatus::Active => 1,
            SigningKeyStatus::Retired => 2,
            SigningKeyStatus::Revoked => 3,
        };
    }
}
