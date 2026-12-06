<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Clients\Registration;

/**
 * Who may register with no initial access token, and how many (docs/design/open-client-registration.md
 * §3): whether registration is open at all, the open registrations one address may make per window, and
 * the unvetted clients never used that may exist at once.
 */
final readonly class OpenRegistration
{
    /**
     * @param positive-int $perAddress    `CLAVIA_CLIENT_REGISTRATION_OPEN_MAX_PER_ADDRESS`.
     * @param positive-int $windowSeconds `CLAVIA_CLIENT_REGISTRATION_OPEN_WINDOW`.
     * @param positive-int $maxUnused     `CLAVIA_CLIENT_REGISTRATION_OPEN_MAX_UNUSED`.
     */
    public function __construct(
        public bool $open,
        public int $perAddress,
        public int $windowSeconds,
        public int $maxUnused,
    ) {
    }

    /** Registration with a token only. */
    public static function closed(): self
    {
        return new self(false, 1, 3600, 100);
    }
}
