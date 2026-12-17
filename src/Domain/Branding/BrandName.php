<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Branding;

use Clavia\Domain\Shared\InvalidValue;

/** The name the sign-in pages show above their heading: 1 to 255 characters on one line. */
final readonly class BrandName
{
    public const int MAX_LENGTH = 255;

    /** @param non-empty-string $value */
    private function __construct(public string $value)
    {
    }

    /** @throws InvalidValue When it is blank, longer than 255 characters or not one line. */
    public static function fromString(string $value): self
    {
        if (
            $value === ''
            || trim($value) === ''
            || ! mb_check_encoding($value, 'UTF-8')
            || mb_strlen($value, 'UTF-8') > self::MAX_LENGTH
            || preg_match('/[\x00-\x1F\x7F]/', $value) === 1
        ) {
            throw new InvalidValue('A display name is 1 to 255 characters on one line.');
        }

        return new self($value);
    }
}
