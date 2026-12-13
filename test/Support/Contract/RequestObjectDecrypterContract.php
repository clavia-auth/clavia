<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Application\Port\RequestObjectDecrypter;
use Clavia\Domain\OAuth2\RequestObject\ContentEncryption;
use Clavia\Domain\OAuth2\RequestObject\EncryptionAlgorithm;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectRefusal;
use Clavia\Domain\Oidc\EncryptionJwk;
use Clavia\Domain\Shared\Base64Url;
use ClaviaTest\Support\ClientEncryption;
use ClaviaTest\Support\RequestObjectEncrypter;
use PHPUnit\Framework\Attributes\Test;

/**
 * The request object decrypter on real JWEs (docs/design/encrypted-request-objects.md §8): each accepted content
 * encryption opens, by this suite's client and by web-token's builder; a key retired within its grace still opens;
 * and the attacks do not: `RSA1_5`, `dir`, a `kid` this server does not hold, a swapped ciphertext, a bad tag, `zip`,
 * `crit`, a header naming a member twice, an algorithm not allowed, and a payload that is not a signed object.
 */
trait RequestObjectDecrypterContract
{
    /** A signed object, as far as the decrypter can tell: three base64url parts. */
    private static string $signed = 'eyJhbGciOiJFUzI1NiJ9.eyJjbGllbnRfaWQiOiJhcHAifQ.c2lnbmF0dXJl';

    abstract protected function decrypter(): RequestObjectDecrypter;

    /** The active encryption key. */
    abstract protected function activeKey(): EncryptionJwk;

    /** Retire the active key, and let `$seconds` pass. */
    abstract protected function retireActiveKeyAndWait(int $seconds): void;

    /** How long a retired key still decrypts. */
    abstract protected function graceSeconds(): int;

    #[Test]
    public function eachAcceptedContentEncryptionOpens(): void
    {
        foreach (ContentEncryption::cases() as $encryption) {
            self::assertSame(
                self::$signed,
                $this->open(RequestObjectEncrypter::encrypt(self::$signed, $this->activeKey(), $encryption)),
                $encryption->value,
            );
            self::assertSame(
                self::$signed,
                $this->open(RequestObjectEncrypter::byTheLibrary(self::$signed, $this->activeKey(), $encryption)),
                $encryption->value . ' by the library',
            );
        }
    }

    #[Test]
    public function aKeyRetiredWithinItsGraceOpensAndNotAfter(): void
    {
        $jwe = RequestObjectEncrypter::encrypt(self::$signed, $this->activeKey());

        $this->retireActiveKeyAndWait($this->graceSeconds() - 1);
        self::assertSame(self::$signed, $this->open($jwe));

        $this->retireActiveKeyAndWait(1);
        self::assertSame(RequestObjectRefusal::Decryption, $this->open($jwe));
    }

    #[Test]
    public function anAcceptedAlgorithmOrContentEncryptionIsOneTheCallerAllows(): void
    {
        $jwe = RequestObjectEncrypter::encrypt(self::$signed, $this->activeKey(), ContentEncryption::A128CbcHs256);

        self::assertSame(
            RequestObjectRefusal::Decryption,
            $this->decrypter()->decrypt($jwe, [EncryptionAlgorithm::RsaOaep256], [ContentEncryption::A256Gcm]),
        );
    }

    #[Test]
    public function theAttacksDoNotOpen(): void
    {
        $key = $this->activeKey();
        $honest = RequestObjectEncrypter::encrypt(self::$signed, $key);
        $other = RequestObjectEncrypter::encrypt('another.signed.object', $key);
        $tag = Base64Url::decode(RequestObjectEncrypter::part($honest, 4));
        $attacks = [
            // RFC 8725 §3.2: PKCS #1 v1.5's padding is an oracle.
            'RSA1_5' => RequestObjectEncrypter::encrypt(
                self::$signed,
                $key,
                header: ['alg' => 'RSA1_5'],
                encryptedKey: ClientEncryption::encryptWithPkcs1To($key, random_bytes(32)),
            ),
            'RSA-OAEP (SHA-1)' => RequestObjectEncrypter::encrypt(
                self::$signed,
                $key,
                header: ['alg' => 'RSA-OAEP'],
                digest: 'sha1',
            ),
            // No shared key exists to encrypt with directly.
            'dir' => RequestObjectEncrypter::encrypt(self::$signed, $key, header: ['alg' => 'dir'], encryptedKey: ''),
            'a kid this server does not hold' => RequestObjectEncrypter::encrypt(
                self::$signed,
                $key,
                header: ['kid' => 'somebody-else'],
            ),
            'no kid' => RequestObjectEncrypter::encrypt(self::$signed, $key, header: ['kid' => null]),
            'a swapped ciphertext' => RequestObjectEncrypter::withPart(
                $honest,
                3,
                RequestObjectEncrypter::part($other, 3),
            ),
            'a bad tag' => RequestObjectEncrypter::withPart(
                $honest,
                4,
                Base64Url::encode($tag ^ str_repeat("\x01", 16)),
            ),
            'a content key of another JWE' => RequestObjectEncrypter::withPart(
                $honest,
                1,
                RequestObjectEncrypter::part($other, 1),
            ),
            // RFC 8725 §3.6: a compression ratio leaks the plaintext.
            'zip' => RequestObjectEncrypter::encrypt(self::$signed, $key, header: ['zip' => 'DEF']),
            'crit' => RequestObjectEncrypter::encrypt(self::$signed, $key, header: ['crit' => ['exp'], 'exp' => 1]),
            'an IV of the wrong size' => RequestObjectEncrypter::withPart($honest, 2, Base64Url::encode('short')),
            'four parts' => implode('.', array_slice(explode('.', $honest), 0, 4)),
            'a header that is not JSON' => RequestObjectEncrypter::withPart($honest, 0, Base64Url::encode('alg')),
            'a header naming alg twice' => RequestObjectEncrypter::withPart(
                $honest,
                0,
                Base64Url::encode(sprintf(
                    '{"alg":"RSA1_5","enc":"A256GCM","kid":"%s","alg":"RSA-OAEP-256"}',
                    $key->kid,
                )),
            ),
        ];
        foreach ($attacks as $attack => $jwe) {
            self::assertSame(RequestObjectRefusal::Decryption, $this->open($jwe), $attack);
        }
    }

    /** RFC 9101 §6.1: encryption never stands in for a signature. */
    #[Test]
    public function aPayloadThatIsNotASignedObjectIsRefused(): void
    {
        foreach (['{"client_id":"app"}', 'eyJhbGciOiJub25lIn0.eyJjbGllbnRfaWQiOiJhcHAifQ.', "a.b.c\n"] as $payload) {
            self::assertSame(
                RequestObjectRefusal::Unsigned,
                $this->open(RequestObjectEncrypter::encrypt($payload, $this->activeKey())),
                $payload,
            );
        }
    }

    private function open(string $jwe): string|RequestObjectRefusal
    {
        return $this->decrypter()->decrypt($jwe, EncryptionAlgorithm::cases(), ContentEncryption::cases());
    }
}
