<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\Remote;

use Clavia\Application\Port\DecryptionFailed;
use Clavia\Application\Port\EncryptionKeys;
use Clavia\Application\Port\OaepDigest;
use Clavia\Domain\Oidc\EncryptionJwk;
use Clavia\Domain\Shared\InvalidValue;

/**
 * {@see EncryptionKeys} held in a KMS (docs/design/encrypted-request-objects.md §4, #396): the keys never come here.
 * The settings name them (`CLAVIA_ENCRYPTION_KEY_REF`, `_NEXT_KEY_REF`, `_RETIRED_KEY_REFS`); this server reads their
 * public halves, keeps them ({@see PublicKeyCache}: a reference names one immutable key version), and hands the
 * provider one content key to decrypt with RSA-OAEP over SHA-256, the request object never.
 *
 * The active key and the next one are published, the active first; a retired key is not, and still decrypts while
 * the operator keeps it listed. Rotation is the operator's: the next key becomes the reference.
 */
final readonly class RemoteEncryptionKeys implements EncryptionKeys
{
    /**
     * @param list<RemoteDecryptionKey> $retired
     */
    public function __construct(
        private RemoteDecryptionKey $active,
        private ?RemoteDecryptionKey $next,
        private array $retired,
        private PublicKeyCache $cache,
    ) {
    }

    /**
     * @throws DecryptionFailed When a published key's provider cannot be read, or its key is not one that decrypts.
     */
    #[\Override]
    public function publicKeys(): array
    {
        return array_map(
            $this->publicKeyOf(...),
            $this->next === null ? [$this->active] : [$this->active, $this->next],
        );
    }

    #[\Override]
    public function decryptKey(string $kid, string $encryptedKey): string
    {
        foreach ([$this->active, ...($this->next === null ? [] : [$this->next]), ...$this->retired] as $key) {
            try {
                $matches = $this->publicKeyOf($key)->kid === $kid;
            } catch (DecryptionFailed) {
                // A provider that cannot be read decrypts nothing: the next key may still be the one.
                continue;
            }
            if ($matches) {
                return $key->decrypt($encryptedKey, OaepDigest::Sha256);
            }
        }

        throw new DecryptionFailed('No encryption key of this server has that kid.');
    }

    /**
     * The active key's public half, as the provider reports it.
     *
     * @throws DecryptionFailed When the provider cannot be read, or the key is not an RSA key that decrypts.
     */
    public function publicKeyOfTheActive(): EncryptionJwk
    {
        return $this->publicKeyOf($this->active);
    }

    /** @throws DecryptionFailed */
    private function publicKeyOf(RemoteDecryptionKey $key): EncryptionJwk
    {
        $cached = $this->cache->encryptionKey($key->reference());
        if ($cached !== null) {
            return $cached;
        }
        $details = openssl_pkey_get_details(
            openssl_pkey_get_public($key->publicKeyPem()) ?: throw new DecryptionFailed('Not an RSA public key.'),
        );
        /** @var array{rsa?: array{n?: string, e?: string}}|false $details */
        $rsa = $details === false ? [] : ($details['rsa'] ?? []);
        if (! isset($rsa['n'], $rsa['e'])) {
            throw new DecryptionFailed(sprintf('The key %s is not an RSA key.', $key->reference()));
        }
        try {
            $jwk = EncryptionJwk::rsa($rsa['n'], $rsa['e']);
        } catch (InvalidValue $unusable) {
            throw new DecryptionFailed($unusable->getMessage(), previous: $unusable);
        }
        $this->cache->putEncryptionKey($key->reference(), $jwk);

        return $jwk;
    }
}
