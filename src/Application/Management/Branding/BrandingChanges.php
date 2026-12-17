<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Branding;

use Clavia\Domain\Branding\BrandName;
use Clavia\Domain\Branding\PageBackground;
use Clavia\Domain\Client\AccentColor;

/**
 * What `PATCH /api/v1/branding` changes: each value with whether it was given, so a value left out is kept and a
 * null one is cleared, Clavia's own taking its place.
 */
final readonly class BrandingChanges
{
    public function __construct(
        public bool $changesName = false,
        public ?BrandName $name = null,
        public bool $changesAccentColor = false,
        public ?AccentColor $accentColor = null,
        public bool $changesLightBackground = false,
        public ?PageBackground $lightBackground = null,
        public bool $changesDarkBackground = false,
        public ?PageBackground $darkBackground = null,
    ) {
    }
}
