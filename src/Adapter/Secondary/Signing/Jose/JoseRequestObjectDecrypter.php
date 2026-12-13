<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\Jose;

use Clavia\Application\Port\DecryptionFailed;
use Clavia\Application\Port\EncryptionKeys;
use Clavia\Application\Port\RequestObjectDecrypter;
use Clavia\Domain\OAuth2\RequestObject\ContentEncryption;
use Clavia\Domain\OAuth2\RequestObject\EncryptionAlgorithm;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectRefusal;
use Clavia\Domain\Shared\Base64Url;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A128CBCHS256;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A128GCM;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256CBCHS512;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256GCM;
use Jose\Component\Encryption\Algorithm\ContentEncryptionAlgorithm;
use JsonException;
use Throwable;

/**
 * {@see RequestObjectDecrypter} on `web-token/jwt-library`'s content encryption, with the content key unwrapped by
 * {@see EncryptionKeys}: the private key never comes here, as a signing key never leaves the signer.
 *
 * In order (docs/design/encrypted-request-objects.md §5.2, §7): five base64url parts; a protected header that is a
 * JSON object naming no member twice, with an accepted `alg` and `enc`, a string `kid`, no `zip` (RFC 8725 §3.6: a
 * compression ratio is an oracle) and no `crit`; no unprotected header exists in the compact form. Then one key
 * operation: the content key unwrapped, and replaced by a random one of the right size when it does not (RFC 7516
 * §11.5), so a bad key and a bad tag take the same steps and give the same answer. Then the content, authenticated
 * with the protected header as additional data (RFC 7516 §5.2 step 14). What it holds must be a compact JWS.
 */
final readonly class JoseRequestObjectDecrypter implements RequestObjectDecrypter
{
    public function __construct(private EncryptionKeys $keys)
    {
    }

    #[\Override]
    public function decrypt(string $jwe, array $algorithms, array $encryptions): string|RequestObjectRefusal
    {
        $parts = explode('.', $jwe);
        if (count($parts) !== 5) {
            return RequestObjectRefusal::Decryption;
        }
        [$encodedHeader, $encodedKey, $encodedIv, $encodedCiphertext, $encodedTag] = $parts;
        try {
            $headerJson = Base64Url::decode($encodedHeader);
            $encryptedKey = Base64Url::decode($encodedKey);
            $iv = Base64Url::decode($encodedIv);
            $ciphertext = Base64Url::decode($encodedCiphertext);
            $tag = Base64Url::decode($encodedTag);
        } catch (Throwable) {
            return RequestObjectRefusal::Decryption;
        }

        $header = self::header($headerJson);
        if ($header === null || array_key_exists('zip', $header) || array_key_exists('crit', $header)) {
            return RequestObjectRefusal::Decryption;
        }
        /** @var mixed $algName */
        $algName = $header['alg'] ?? null;
        /** @var mixed $encName */
        $encName = $header['enc'] ?? null;
        /** @var mixed $kid */
        $kid = $header['kid'] ?? null;
        $alg = is_string($algName) ? EncryptionAlgorithm::tryFrom($algName) : null;
        $enc = is_string($encName) ? ContentEncryption::tryFrom($encName) : null;
        if (
            $alg === null || ! in_array($alg, $algorithms, true)
            || $enc === null || ! in_array($enc, $encryptions, true)
            || ! is_string($kid) || $kid === ''
            || $encryptedKey === '' || $ciphertext === ''
        ) {
            return RequestObjectRefusal::Decryption;
        }
        $content = self::content($enc);
        if (strlen($iv) * 8 !== $content->getIVSize()) {
            return RequestObjectRefusal::Decryption;
        }

        $keySize = max(1, intdiv($content->getCEKSize(), 8));
        try {
            $contentKey = $this->keys->decryptKey($kid, $encryptedKey);
        } catch (DecryptionFailed) {
            $contentKey = '';
        }
        if (strlen($contentKey) !== $keySize) {
            // RFC 7516 §11.5: carry on with a key that cannot work, so this failure looks like a bad tag.
            $contentKey = random_bytes($keySize);
        }

        try {
            $payload = $content->decryptContent($ciphertext, $contentKey, $iv, null, $encodedHeader, $tag);
        } catch (Throwable) {
            return RequestObjectRefusal::Decryption;
        }

        // Signed inside, always (RFC 9101 §6.1): the payload is a compact JWS, read as one next.
        return preg_match('/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/D', $payload) === 1
            ? $payload
            : RequestObjectRefusal::Unsigned;
    }

    /** @return array<string, mixed>|null */
    private static function header(string $json): ?array
    {
        if (JsonMembers::namedTwice($json)) {
            return null;
        }
        try {
            /** @var mixed $header */
            $header = json_decode($json, true, 4, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }
        if (! is_array($header) || $header === [] || array_is_list($header)) {
            return null;
        }

        /** @var array<string, mixed> JSON members are named by strings. */
        return array_combine(array_map(strval(...), array_keys($header)), array_values($header));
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
}
