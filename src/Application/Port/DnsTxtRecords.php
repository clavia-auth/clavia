<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Port;

/**
 * The `TXT` records DNS publishes at a name (RFC 1035 §3.3.14): how a custom domain's tenant proves it controls
 * the domain (docs/design/multi-tenancy-organisations.md §5.4).
 *
 * Asked through the resolver the server runs with. A name with no record, one that does not exist and one the
 * resolver could not answer for are alike: none, so a domain is never verified by a failure, and a verified one
 * lapses only when its record stays missing for days.
 */
interface DnsTxtRecords
{
    /**
     * Each record's value, its character-strings joined in order (RFC 7208 §3.3 reads them so).
     *
     * @param non-empty-string $name A host name, without a trailing dot.
     *
     * @return list<string>
     */
    public function at(string $name): array;
}
