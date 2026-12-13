<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\OAuth2\RequestObject;

use Clavia\Domain\Shared\InvalidValue;

/**
 * What a client declared it encrypts its request objects with (OpenID Connect Dynamic Client Registration §2,
 * `request_object_encryption_alg` and `request_object_encryption_enc`; docs/design/encrypted-request-objects.md §5.3).
 * An encrypted object using anything else is refused.
 *
 * Registration §2: `enc` is given only with `alg`, and when `alg` is given alone, `enc` defaults to `A128CBC-HS256`.
 * The default is applied when an object is read, never stored: what the client sent is what it is shown.
 */
final readonly class RequestObjectEncryption
{
    /** Registration §2: "the default for this value is A128CBC-HS256". */
    public const ContentEncryption DEFAULT_ENCRYPTION = ContentEncryption::A128CbcHs256;

    private function __construct(public EncryptionAlgorithm $algorithm, public ?ContentEncryption $encryption)
    {
    }

    /**
     * The pins a client declared; null when it declared none.
     *
     * @throws InvalidValue When `enc` is given without `alg`.
     */
    public static function of(?EncryptionAlgorithm $algorithm, ?ContentEncryption $encryption): ?self
    {
        if ($algorithm === null) {
            if ($encryption !== null) {
                throw new InvalidValue(
                    'request_object_encryption_enc is given with request_object_encryption_alg (OpenID Connect '
                    . 'Dynamic Client Registration §2).',
                );
            }

            return null;
        }

        return new self($algorithm, $encryption);
    }

    /** @return non-empty-list<EncryptionAlgorithm> The key management algorithms an object of this client may use. */
    public function algorithms(): array
    {
        return [$this->algorithm];
    }

    /** @return non-empty-list<ContentEncryption> The content encryptions an object of this client may use. */
    public function encryptions(): array
    {
        return [$this->encryption ?? self::DEFAULT_ENCRYPTION];
    }
}
