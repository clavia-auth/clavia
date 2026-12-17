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
 * Every key a tenant keeps at the instance's providers, by usage (docs/design/multi-tenancy-organisations.md §2): a
 * usage with none is kept by this server, in the tenant's own rows. The SAML service provider's keys go as a pair
 * ({@see assertTheSamlPair()}).
 */
final readonly class TenantKeyReferences
{
    /** @param array<string, KeyReferences> $byUsage */
    private function __construct(private array $byUsage)
    {
    }

    public static function none(): self
    {
        return new self([]);
    }

    /**
     * @param array<string, KeyReferences> $byUsage By {@see KeyUsage} value.
     *
     * @throws InvalidValue When a reference is named twice.
     */
    public static function of(array $byUsage): self
    {
        $keys = new self(array_filter(
            $byUsage,
            static fn (string $usage): bool => KeyUsage::tryFrom($usage) !== null,
            ARRAY_FILTER_USE_KEY,
        ));
        $all = $keys->references();
        if (count(array_unique($all)) !== count($all)) {
            throw new InvalidValue('A key reference names one key of one usage.');
        }
        return $keys;
    }

    /**
     * The SAML service provider's keys go as a pair: both or neither, and a next key for both or neither.
     *
     * @throws InvalidValue When they are not one.
     */
    public function assertTheSamlPair(): void
    {
        $signing = $this->for(KeyUsage::SamlSigning);
        $encryption = $this->for(KeyUsage::SamlEncryption);
        if (($signing === null) !== ($encryption === null)) {
            throw new InvalidValue('The SAML service provider\'s signing and encryption keys go together.');
        }
        if ($signing !== null && $encryption !== null && ($signing->next === null) !== ($encryption->next === null)) {
            throw new InvalidValue('A next SAML key pair names both keys, or neither.');
        }
    }

    public function for(KeyUsage $usage): ?KeyReferences
    {
        return $this->byUsage[$usage->value] ?? null;
    }

    /**
     * The same keys, with `$usage`'s replaced.
     *
     * @throws InvalidValue
     */
    public function with(KeyUsage $usage, KeyReferences $references): self
    {
        return self::of([$usage->value => $references] + $this->byUsage);
    }

    /** @return list<KeyUsage> The usages kept at the provider, in the enum's order. */
    public function usages(): array
    {
        return array_values(array_filter(
            KeyUsage::cases(),
            fn (KeyUsage $usage): bool => isset($this->byUsage[$usage->value]),
        ));
    }

    /** @return list<non-empty-string> */
    public function references(): array
    {
        return array_merge(...array_map(
            static fn (KeyReferences $references): array => $references->all(),
            array_values($this->byUsage),
        ));
    }
}
