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
 * The label a tenant's hosts are named by: `acme` is served at `auth.acme.{root}` and
 * `management.acme.{root}` (docs/design/multi-tenancy.md §2).
 *
 * It is part of the tenant's issuer, which relying parties hold exactly (OIDC Discovery §4.3), so
 * it never changes. It is one DNS label of 3 to 40 lower-case letters, digits and hyphens, neither
 * starting nor ending with one (RFC 1123 §2.1), and never with hyphens in its third and fourth
 * places: those are reserved for internationalised labels (RFC 5890 §2.3.1), and an `xn--` label
 * could display as a look-alike of another tenant's. The labels infrastructure needs are reserved.
 */
final readonly class TenantSlug
{
    /** Labels that name infrastructure under the root domain, never a tenant. */
    public const array RESERVED = [
        'admin',
        'api',
        'auth',
        'autoconfig',
        'autodiscover',
        'default',
        'mail',
        'management',
        'mta-sts',
        'static',
        'system',
        'www',
    ];

    private const string PATTERN = '/^(?!..--)[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$/D';

    /** @param non-empty-string $value */
    private function __construct(public string $value)
    {
    }

    /**
     * @throws InvalidValue When the value is not such a label, or is reserved.
     */
    public static function fromString(string $value): self
    {
        if (preg_match(self::PATTERN, $value) !== 1) {
            throw new InvalidValue(
                'A tenant slug is 3 to 40 characters among a-z, 0-9 and "-", neither starting nor ending with "-", '
                . 'and without "--" in its third and fourth places.',
            );
        }
        if (in_array($value, self::RESERVED, true)) {
            throw new InvalidValue('That tenant slug is reserved: it names infrastructure.');
        }
        assert($value !== '');

        return new self($value);
    }

    public function equals(self $other): bool
    {
        return $this->value === $other->value;
    }
}
