<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Organization;

use Clavia\Domain\Shared\InvalidValue;

/**
 * An organisation's name: what a person or a link types (the authorization request's `organization` parameter, in a
 * later slice), unique in its tenant. A lower-case label, 1 to 50 of `a-z`, `0-9`, `-` and `_`, starting with a
 * letter or a digit, so it reads the same wherever it is written and never needs encoding in a URL.
 */
final readonly class OrganizationName
{
    public const int MAX_LENGTH = 50;

    /** @param non-empty-string $value */
    private function __construct(public string $value)
    {
    }

    /**
     * @throws InvalidValue When the value is not such a label.
     */
    public static function fromString(string $value): self
    {
        if ($value === '' || preg_match('/^[a-z0-9][a-z0-9_-]{0,49}$/D', $value) !== 1) {
            throw new InvalidValue(
                'An organization name is 1 to 50 characters among a-z, 0-9, "-" and "_", starting with a letter or '
                . 'a digit.',
            );
        }

        return new self($value);
    }

    public function equals(self $other): bool
    {
        return $this->value === $other->value;
    }
}
