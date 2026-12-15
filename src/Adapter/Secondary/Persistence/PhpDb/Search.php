<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Persistence\PhpDb;

use Clavia\Domain\Shared\PageRequest;

/**
 * The `WHERE` clause and parameters of a paged search: a case-insensitive substring
 * match across some columns, with the wildcards of `LIKE` escaped, and the list's own
 * filters joined to it ({@see self::narrowedBy()}).
 *
 * Without the escaping, a search for `100%` would match every row beginning with
 * `100`, and one for `_` every row — wrong in a way that is very hard to report. The
 * value is a bound parameter either way; this is about meaning, not injection.
 */
final readonly class Search
{
    /** `WHERE` and every condition joined by `AND`: the tenant's rows at least, but for the instance's tables. */
    public string $where;

    /**
     * @param list<string>          $conditions Each one whole: the search's alternatives in parentheses.
     * @param array<string, string> $parameters
     */
    private function __construct(
        private array $conditions,
        public array $parameters,
    ) {
        $this->where = $conditions === [] ? '' : 'WHERE ' . implode(' AND ', $conditions);
    }

    /**
     * @param non-empty-list<string> $columns Column names written by the repository, never by a caller.
     */
    public static function across(PageRequest $request, array $columns): self
    {
        // The tenant first (docs/design/multi-tenancy.md §2): a list is the scope's tenant's, whatever else
        // narrows it. `:tenant` is the database's to give.
        $tenant = 'tenant_id = :' . Database::TENANT;
        if ($request->search === '') {
            return new self([$tenant], []);
        }

        $alternatives = array_map(
            static fn (string $column): string => $column . " ILIKE :search ESCAPE '\\'",
            $columns,
        );

        return new self(
            [$tenant, '(' . implode(' OR ', $alternatives) . ')'],
            ['search' => '%' . addcslashes($request->search, '\\%_') . '%'],
        );
    }

    /**
     * A search of a table that is the instance's, not a tenant's: the tenants themselves. The one list that
     * does not lead with the tenant in scope, named so.
     *
     * @param non-empty-list<string> $columns Column names written by the repository, never by a caller.
     */
    public static function acrossTheInstance(PageRequest $request, array $columns): self
    {
        if ($request->search === '') {
            return new self([], []);
        }
        $alternatives = array_map(
            static fn (string $column): string => $column . " ILIKE :search ESCAPE '\\'",
            $columns,
        );

        return new self(
            ['(' . implode(' OR ', $alternatives) . ')'],
            ['search' => '%' . addcslashes($request->search, '\\%_') . '%'],
        );
    }

    /**
     * The search narrowed by one of the list's filters, which every row listed must also meet.
     *
     * @param string                $condition  SQL written by the repository — columns and placeholders
     *                                          only — never by a caller.
     * @param array<string, string> $parameters The values bound to its placeholders, named apart from `search`.
     */
    public function narrowedBy(string $condition, array $parameters): self
    {
        return new self([...$this->conditions, '(' . $condition . ')'], $this->parameters + $parameters);
    }

    /**
     * Only the rows whose `$column` is among `$values`, sent as one JSON array rather than a
     * parameter each, so a list of any length is one statement.
     *
     * @param string       $column Written by the repository, never by a caller.
     * @param list<string> $values
     * @param string|null  $cast   The column's type, when it is not text (`uuid`).
     */
    public function among(string $column, array $values, ?string $cast = null): self
    {
        $element = 'jsonb_array_elements_text(CAST(:among AS jsonb))';
        if ($cast !== null) {
            $element = sprintf('CAST(%s AS %s)', $element, $cast);
        }

        return $this->narrowedBy(
            sprintf('%s IN (SELECT %s)', $column, $element),
            ['among' => Jsonb::encode($values)],
        );
    }

    /**
     * The parameters together with the page's `LIMIT` and `OFFSET`.
     *
     * @return array<string, string|int>
     */
    public function pageParameters(PageRequest $request): array
    {
        return $this->parameters + ['limit' => $request->perPage, 'offset' => $request->offset()];
    }
}
