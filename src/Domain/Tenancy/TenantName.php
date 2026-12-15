<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Tenancy;

use Clavia\Domain\Shared\InvalidValue;

/**
 * What a tenant is called where people read it: 1 to 100 printable characters, kept as given.
 */
final readonly class TenantName
{
    private const int MAX_LENGTH = 100;

    /** @param non-empty-string $value */
    private function __construct(public string $value)
    {
    }

    /**
     * @throws InvalidValue When the name is empty, too long, or holds a control or format character.
     */
    public static function fromString(string $value): self
    {
        if (
            $value === ''
            || trim($value) === ''
            || mb_strlen($value) > self::MAX_LENGTH
            || preg_match('/[\\p{Cc}\\p{Cf}]/u', $value) !== 0
        ) {
            throw new InvalidValue('A tenant name is 1 to 100 printable characters.');
        }

        return new self($value);
    }
}
