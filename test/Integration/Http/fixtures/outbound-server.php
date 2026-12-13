<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

// A router for `php -S`, for OutboundTransportTest: a small answer, and a large one of undeclared length.
/** @var string $uri */
$uri = $_SERVER['REQUEST_URI'] ?? '/';
$path = (string) parse_url($uri, PHP_URL_PATH);
header('Content-Type: application/json');
if ($path === '/large') {
    // No Content-Length: the body's size is known only as it arrives.
    $chunk = str_repeat(' ', 65_536);
    for ($sent = 0; $sent < 4 * 1_048_576; $sent += strlen($chunk)) {
        echo $chunk;
        flush();
    }

    return true;
}
echo '{"ok":true}';

return true;
