<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Adapter\Secondary\Signing\Jose\JoseRequestObjectDecrypter;
use Clavia\Adapter\Secondary\Signing\Remote\RemoteDecryptionKey;
use Clavia\Adapter\Secondary\Signing\Remote\RemoteEncryptionKeys;
use Clavia\Application\Port\DecryptionFailed;
use Clavia\Domain\OAuth2\RequestObject\ContentEncryption;
use Clavia\Domain\OAuth2\RequestObject\EncryptionAlgorithm;
use Clavia\Domain\Oidc\EncryptionJwk;
use ClaviaTest\Support\ClientEncryption;
use ClaviaTest\Support\Fake\InMemoryPublicKeyCache;
use ClaviaTest\Support\RequestObjectEncrypter;
use PHPUnit\Framework\Attributes\Test;

/**
 * The encryption keys held at a provider (docs/design/encrypted-request-objects.md §4, #396), over the provider's
 * recorded answers: the active and next keys published from their public halves, a content key encrypted with
 * RSA-OAEP-256 to the active, next or a retired key decrypted there, an unknown `kid` refused, the public halves read
 * once, and a whole encrypted request object opened.
 */
trait RemoteEncryptionKeysContract
{
    private ?InMemoryPublicKeyCache $publicKeys = null;

    /** The provider's key number `$index`, made to decrypt with RSA-OAEP over SHA-256. */
    abstract protected function decryptionKey(int $index): RemoteDecryptionKey;

    /** How many calls the provider has answered so far. */
    abstract protected function providerCalls(): int;

    #[Test]
    public function theActiveAndNextKeysArePublishedActiveFirst(): void
    {
        $keys = $this->remoteKeys(next: true, retired: true);

        $published = $keys->publicKeys();

        self::assertCount(2, $published, 'Never the retired key.');
        self::assertSame($this->jwkOf(0)->kid, $published[0]->kid);
        self::assertSame($this->jwkOf(1)->kid, $published[1]->kid);
        self::assertSame('enc', $published[0]->toArray()['use']);
    }

    #[Test]
    public function aContentKeyEncryptedToTheActiveNextOrARetiredKeyIsDecryptedAtTheProvider(): void
    {
        $keys = $this->remoteKeys(next: true, retired: true);

        foreach ([0, 1, 2] as $index) {
            $jwk = $this->jwkOf($index);
            $contentKey = random_bytes(32);
            self::assertSame(
                $contentKey,
                $keys->decryptKey($jwk->kid, ClientEncryption::encryptTo($jwk, $contentKey)),
                'Key ' . $index,
            );
        }
    }

    #[Test]
    public function aKidNoListedKeyHasIsRefused(): void
    {
        $keys = $this->remoteKeys();

        $this->expectException(DecryptionFailed::class);
        $keys->decryptKey('somebody-else', ClientEncryption::encryptTo($this->jwkOf(0), random_bytes(32)));
    }

    #[Test]
    public function thePublicHalvesAreReadOnceThenServedFromTheCache(): void
    {
        $keys = $this->remoteKeys(next: true);
        $keys->publicKeys();
        $calls = $this->providerCalls();

        $keys->publicKeys();

        self::assertSame($calls, $this->providerCalls());
    }

    #[Test]
    public function anEncryptedRequestObjectOpensWithTheKeyAtTheProvider(): void
    {
        $signed = 'eyJhbGciOiJFUzI1NiJ9.eyJjbGllbnRfaWQiOiJhcHAifQ.c2lnbmF0dXJl';
        $decrypter = new JoseRequestObjectDecrypter($this->remoteKeys());

        self::assertSame($signed, $decrypter->decrypt(
            RequestObjectEncrypter::encrypt($signed, $this->jwkOf(0)),
            EncryptionAlgorithm::cases(),
            ContentEncryption::cases(),
        ));
    }

    private function remoteKeys(bool $next = false, bool $retired = false): RemoteEncryptionKeys
    {
        $this->publicKeys = new InMemoryPublicKeyCache();

        return new RemoteEncryptionKeys(
            $this->decryptionKey(0),
            $next ? $this->decryptionKey(1) : null,
            $retired ? [$this->decryptionKey(2)] : [],
            $this->publicKeys,
        );
    }

    /** The public half of key `$index`, as a client reads it: from the provider's own answer. */
    private function jwkOf(int $index): EncryptionJwk
    {
        $details = openssl_pkey_get_details(
            openssl_pkey_get_public($this->decryptionKey($index)->publicKeyPem()) ?: self::fail('No public key.'),
        );
        self::assertIsArray($details);
        /** @var array{rsa: array{n: string, e: string}} $details */

        return EncryptionJwk::rsa($details['rsa']['n'], $details['rsa']['e']);
    }
}
