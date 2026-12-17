<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Branding;

use Clavia\Domain\Branding\CustomCssRefusal;
use RuntimeException;

/** A tenant's stylesheet held to {@see \Clavia\Domain\Branding\CustomCssPolicy} and refused: each refusal, by line. */
final class CustomCssRefused extends RuntimeException
{
    /** @param non-empty-list<CustomCssRefusal> $refusals */
    public function __construct(public readonly array $refusals)
    {
        parent::__construct('The stylesheet holds what a tenant may not write.');
    }
}
