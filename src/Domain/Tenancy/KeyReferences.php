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
 * The keys of one usage a tenant keeps at the provider, named by their references (docs/design/multi-tenancy-
 * organisations.md §2, §5.5): the active key, the next one if the operator named it, and the retired ones still
 * published or decrypting, as the system tenant's are named by its settings (`CLAVIA_SIGNING_KEY_REF`,
 * `_NEXT_KEY_REF`, `_RETIRED_KEY_REFS`). Rotation is the operator's: the references move.
 *
 * A reference is what the provider calls one key version (an ARN, a resource name, a key's URL), never published.
 * Each is named once.
 */
final readonly class KeyReferences
{
    /** How many retired keys one usage may keep. */
    public const int MAX_RETIRED = 10;

    private const string REFERENCE = '/^[\x21-\x7e]{1,512}$/D';

    /**
     * @param non-empty-string       $active
     * @param non-empty-string|null  $next
     * @param list<non-empty-string> $retired Newest first.
     */
    private function __construct(
        public string $active,
        public ?string $next,
        public array $retired,
    ) {
    }

    /**
     * @param list<string> $retired
     *
     * @throws InvalidValue When a reference is no reference, one is named twice, or a usage that keeps no retired key
     *                      is given some.
     */
    public static function of(KeyUsage $usage, string $active, ?string $next, array $retired): self
    {
        $all = [$active, ...($next === null ? [] : [$next]), ...$retired];
        foreach ($all as $reference) {
            if (preg_match(self::REFERENCE, $reference) !== 1) {
                throw new InvalidValue('A key reference is 1 to 512 visible ASCII characters.');
            }
        }
        if (count(array_unique($all)) !== count($all)) {
            throw new InvalidValue('Each key reference is named once.');
        }
        if ($retired !== [] && ! $usage->keepsRetiredKeys()) {
            throw new InvalidValue('A SAML signing key is not kept once replaced: name no retired one.');
        }
        if (count($retired) > self::MAX_RETIRED) {
            throw new InvalidValue(sprintf('At most %d retired keys are kept.', self::MAX_RETIRED));
        }
        assert($active !== '' && $next !== '');
        $kept = [];
        foreach ($retired as $reference) {
            assert($reference !== '');
            $kept[] = $reference;
        }

        return new self($active, $next, $kept);
    }

    /** @return list<non-empty-string> Every reference, the active one first. */
    public function all(): array
    {
        return [$this->active, ...($this->next === null ? [] : [$this->next]), ...$this->retired];
    }

    public function equals(self $other): bool
    {
        return $this->all() === $other->all() && $this->next === $other->next;
    }
}
