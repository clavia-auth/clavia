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
use Clavia\Domain\Shared\SecretGenerator;

/**
 * The identifier of an organisation: `org_` and 16 letters and digits (docs/design/multi-tenancy-organisations.md
 * §2). It is what tokens will carry (`org_id`), so it never changes; the name, which people type, may.
 */
final readonly class OrganizationId
{
    private const string PREFIX = 'org';

    /** @param non-empty-string $value */
    private function __construct(public string $value)
    {
    }

    public static function generate(SecretGenerator $secrets): self
    {
        return new self($secrets->prefixedId(self::PREFIX));
    }

    /**
     * @throws InvalidValue When the value is not `org_` followed by 16 letters and digits.
     */
    public static function fromString(string $value): self
    {
        if ($value === '' || preg_match('/^org_[A-Za-z0-9]{16}$/D', $value) !== 1) {
            throw new InvalidValue('An organization id is "org_" followed by 16 letters and digits.');
        }

        return new self($value);
    }

    public function equals(self $other): bool
    {
        return $this->value === $other->value;
    }
}
