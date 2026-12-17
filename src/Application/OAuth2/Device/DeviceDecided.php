<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\Device;

/**
 * The person's decision is recorded: the device hears it at its next poll.
 */
final readonly class DeviceDecided
{
    /**
     * @param string $clientName   The application the device runs, as the review named it: its name, or
     *                             its id when it has none.
     * @param bool   $approved     False for a refusal — the person's, or the server's on their behalf.
     * @param bool   $noPermission The person allowed it, but holds nothing on the API it is for, so
     *                             it was refused all the same.
     * @param bool   $notAMember   The person allowed it, but is not a member of the organisation it is for, so it
     *                             was refused all the same (docs/design/multi-tenancy-organisations.md §5.1).
     */
    public function __construct(
        public string $clientName,
        public bool $approved,
        public bool $noPermission = false,
        public bool $notAMember = false,
    ) {
    }
}
