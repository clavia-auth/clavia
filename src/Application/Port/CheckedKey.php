<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

/** What {@see KeyReferenceCheck} found: the key's thumbprint when the reference works, why it does not otherwise. */
final readonly class CheckedKey
{
    /**
     * @param non-empty-string|null $thumbprint
     * @param non-empty-string|null $refusal
     */
    private function __construct(public ?string $thumbprint, public ?string $refusal)
    {
    }

    /** @param non-empty-string $thumbprint */
    public static function works(string $thumbprint): self
    {
        return new self($thumbprint, null);
    }

    /** @param non-empty-string $refusal */
    public static function refused(string $refusal): self
    {
        return new self(null, $refusal);
    }
}
