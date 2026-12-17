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
 * A host of a tenant's own, its sign-in pages served there once DNS proves it is the tenant's
 * (`login.acme.example`, docs/design/multi-tenancy-organisations.md §2, *Custom domains*).
 *
 * A fully qualified host name, kept in lower case (RFC 4343: names compare ignoring case): two labels or
 * more, each 1 to 63 of `a-z0-9-` neither starting nor ending with a hyphen (RFC 1123 §2.1), 253
 * characters at most, no trailing dot, and a last label that starts with a letter, so that no IPv4
 * address is a domain. An internationalised name is given in its ASCII form (`xn--…`, RFC 5890), as DNS
 * holds it.
 */
final readonly class CustomDomainName
{
    private const string PATTERN =
        '/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/D';

    /** @param non-empty-string $value */
    private function __construct(public string $value)
    {
    }

    /**
     * @throws InvalidValue When the value is no such host name.
     */
    public static function fromString(string $value): self
    {
        $value = strtolower($value);
        if (preg_match(self::PATTERN, $value) !== 1) {
            throw new InvalidValue(
                'A custom domain is a host name of two labels or more, each of a-z, 0-9 and "-", with no trailing dot.',
            );
        }
        assert($value !== '');

        return new self($value);
    }

    /** Whether two hosts, either of which may be a tenant's own (null), are the same. */
    public static function same(?self $one, ?self $other): bool
    {
        return $one?->value === $other?->value;
    }

    /** Whether this host is the root domain or under it, where only the hosts Clavia derives may be. */
    public function isWithin(string $rootDomain): bool
    {
        $root = strtolower($rootDomain);

        return $this->value === $root || str_ends_with($this->value, '.' . $root);
    }

    public function equals(self $other): bool
    {
        return $this->value === $other->value;
    }
}
