<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Tenancy;

use Clavia\Domain\Tenancy\KeyUsage;
use RuntimeException;

/**
 * A reference that does not name a working key of the provider for its usage: `422`, at its member
 * (`/signing/active`, `/encryption/retired/0`…), naming why and never the reference.
 */
final class KeyReferenceRefused extends RuntimeException
{
    public function __construct(public readonly KeyUsage $usage, public readonly string $member, string $reason)
    {
        parent::__construct($reason);
    }

    /** The JSON pointer of the member at fault. */
    public function pointer(): string
    {
        return '/' . $this->usage->value . '/' . $this->member;
    }
}
