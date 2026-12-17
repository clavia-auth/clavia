<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Client;

use Clavia\Domain\Branding\Logo;
use Clavia\Domain\Shared\InvalidValue;

/**
 * An application's logo on the sign-in pages: a {@see Logo}, held to its rules, and the application it is for.
 */
final readonly class ClientLogo
{
    public const int MAX_BYTES = Logo::MAX_BYTES;
    public const int MIN_SIDE = Logo::MIN_SIDE;
    public const int MAX_SIDE = Logo::MAX_SIDE;

    /**
     * @param non-empty-string $mediaType
     * @param non-empty-string $content
     * @param non-empty-string $version   The first sixteen hexadecimal digits of the content's SHA-256: what
     *                                    the pages name it by, so a new logo is a new address.
     */
    private function __construct(
        public ClientId $clientId,
        public string $mediaType,
        public string $content,
        public string $version,
    ) {
    }

    /** @throws InvalidValue For anything but a PNG, JPEG or WebP image within the bounds. */
    public static function fromBytes(ClientId $clientId, string $content): self
    {
        $logo = Logo::fromBytes($content);

        return new self($clientId, $logo->mediaType, $logo->content, $logo->version);
    }

    /**
     * As kept, read back: held to the same rules.
     *
     * @throws InvalidValue
     */
    public static function restore(ClientId $clientId, string $content): self
    {
        return self::fromBytes($clientId, $content);
    }
}
