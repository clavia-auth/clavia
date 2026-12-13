<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support;

use Clavia\Domain\OAuth2\RequestObject\ContentEncryption;
use Clavia\Domain\Oidc\EncryptionJwk;
use Clavia\Domain\Shared\Base64Url;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A128CBCHS256;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A128GCM;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256CBCHS512;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256GCM;
use Jose\Component\Encryption\Algorithm\ContentEncryptionAlgorithm;
use Jose\Component\Encryption\Algorithm\KeyEncryption\RSAOAEP256;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\Serializer\CompactSerializer;

/**
 * A client encrypting a request object to this server (RFC 9101 §6.1), as a test needs it: honestly, or with the
 * header, the key or the parts it is told to get wrong. {@see self::byTheLibrary()} builds one with web-token's own
 * builder, so the adapter is not only checked against this class's idea of a JWE.
 */
final class RequestObjectEncrypter
{
    /**
     * @param array<string, mixed> $header       Merged over `alg`, `enc` and `kid`; a null value removes a member.
     * @param string|null          $encryptedKey The JWE Encrypted Key to send instead of the one made.
     */
    public static function encrypt(
        string $payload,
        EncryptionJwk $to,
        ContentEncryption $encryption = ContentEncryption::A256Gcm,
        array $header = [],
        ?string $encryptedKey = null,
        string $digest = 'sha256',
    ): string {
        $content = self::content($encryption);
        $contentKey = random_bytes(max(1, intdiv($content->getCEKSize(), 8)));
        $protected = array_filter(
            [...['alg' => 'RSA-OAEP-256', 'enc' => $encryption->value, 'kid' => $to->kid], ...$header],
            static fn (mixed $value): bool => $value !== null,
        );
        $encodedHeader = Base64Url::encode(json_encode($protected, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        $iv = random_bytes(max(1, intdiv($content->getIVSize(), 8)));
        $tag = null;
        $ciphertext = $content->encryptContent($payload, $contentKey, $iv, null, $encodedHeader, $tag);

        return implode('.', [
            $encodedHeader,
            Base64Url::encode($encryptedKey ?? ClientEncryption::encryptTo($to, $contentKey, $digest)),
            Base64Url::encode($iv),
            Base64Url::encode($ciphertext),
            Base64Url::encode((string) $tag),
        ]);
    }

    /** RSA-OAEP-256 and `$encryption`, by `web-token/jwt-library`'s builder. */
    public static function byTheLibrary(
        string $payload,
        EncryptionJwk $to,
        ContentEncryption $encryption = ContentEncryption::A256Gcm,
    ): string {
        $jwe = new JWEBuilder(new AlgorithmManager([new RSAOAEP256(), self::content($encryption)]))
            ->withPayload($payload)
            ->withSharedProtectedHeader(['alg' => 'RSA-OAEP-256', 'enc' => $encryption->value, 'kid' => $to->kid])
            ->addRecipient(new JWK($to->toArray()))
            ->build();

        return new CompactSerializer()->serialize($jwe, 0);
    }

    /** The JWE with one part replaced: 0 the header, 1 the key, 2 the IV, 3 the ciphertext, 4 the tag. */
    public static function withPart(string $jwe, int $part, string $encoded): string
    {
        $parts = explode('.', $jwe);
        $parts[$part] = $encoded;

        return implode('.', $parts);
    }

    public static function part(string $jwe, int $part): string
    {
        return explode('.', $jwe)[$part] ?? '';
    }

    private static function content(ContentEncryption $encryption): ContentEncryptionAlgorithm
    {
        return match ($encryption) {
            ContentEncryption::A256Gcm => new A256GCM(),
            ContentEncryption::A128Gcm => new A128GCM(),
            ContentEncryption::A256CbcHs512 => new A256CBCHS512(),
            ContentEncryption::A128CbcHs256 => new A128CBCHS256(),
        };
    }

    private function __construct()
    {
    }
}
