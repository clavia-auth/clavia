<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\PageRequest;
use LogicException;

/**
 * The `page`, `per_page` and `q` query parameters every list operation takes, as a
 * {@see PageRequest}, and the `ids` the lists of users, clients and roles take. The contract has
 * already typed and bounded them; absent ones take its defaults.
 */
final class Paging
{
    private function __construct()
    {
    }

    /**
     * @throws InvalidValue
     */
    public static function fromRequest(ManagementRequest $request): PageRequest
    {
        return PageRequest::of(
            self::integer($request->query('page'), 'page', 1),
            self::integer($request->query('per_page'), 'per_page', 50),
            self::string($request->query('q')),
        );
    }

    /**
     * The ids a list is narrowed to (`ids`), each sent as a parameter of its own (`?ids=…&ids=…`, the
     * contract's exploded array: a client id may hold a comma); the contract has already bounded them
     * to 100, none twice, each of its kind's form. Null when the list is not narrowed.
     *
     * @template T
     *
     * @param callable(string): T $id The kind of id: `UserId::fromString(...)`, say.
     *
     * @return list<T>|null
     */
    public static function ids(ManagementRequest $request, callable $id): ?array
    {
        $value = $request->query('ids');
        if ($value === null) {
            return null;
        }
        if (! is_array($value)) {
            throw new LogicException("The contract lets 'ids' through as a non-array.");
        }

        $ids = [];
        /** @var mixed $item */
        foreach ($value as $item) {
            $ids[] = $id(is_string($item)
                ? $item
                : throw new LogicException("The contract lets 'ids' through with a non-string."));
        }

        return $ids;
    }

    private static function integer(mixed $value, string $name, int $default): int
    {
        return match (true) {
            $value === null => $default,
            is_int($value) => $value,
            default => throw new LogicException(sprintf("The contract lets '%s' through as a non-integer.", $name)),
        };
    }

    private static function string(mixed $value): string
    {
        return match (true) {
            $value === null => '',
            is_string($value) => $value,
            default => throw new LogicException("The contract lets 'q' through as a non-string."),
        };
    }
}
