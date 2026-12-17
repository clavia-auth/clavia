<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy\CustomDomains;

/** What `domains:check` did in a tenant, or in all of them added up. */
final readonly class DomainsChecked
{
    /**
     * @param non-negative-int $checked The verified domains whose record was looked for.
     * @param non-negative-int $failing Those whose record was missing, still serving.
     * @param non-negative-int $lapsed  Those switched off, their record missing for seven days.
     */
    public function __construct(public int $checked, public int $failing, public int $lapsed)
    {
    }

    public static function none(): self
    {
        return new self(0, 0, 0);
    }

    public function plus(self $other): self
    {
        return new self(
            $this->checked + $other->checked,
            $this->failing + $other->failing,
            $this->lapsed + $other->lapsed,
        );
    }
}
