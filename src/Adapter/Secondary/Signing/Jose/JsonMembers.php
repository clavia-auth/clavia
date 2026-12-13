<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\Jose;

use JsonException;

/**
 * A member named twice in a JSON object, which a JOSE header (RFC 7515 §4, RFC 7516 §4) and a JWT's claims (RFC 7519
 * §4) must not do: PHP's decoder keeps the last of two, so a second `redirect_uri` or `alg` could hide behind the first
 * in whatever reads the text differently.
 */
final class JsonMembers
{
    /**
     * Whether any object in `$json` names a member twice. A scan of the text, since a decoder keeps only
     * one of them: each string followed by a colon inside an object is a member name, compared decoded,
     * so `"a"` and `"a"` are the same name. Text that is not JSON is left for the decoder to refuse.
     */
    public static function namedTwice(string $json): bool
    {
        /** @var list<array<string, true>|null> $scopes An object's names so far, or null for an array. */
        $scopes = [];
        $length = strlen($json);
        for ($at = 0; $at < $length; $at++) {
            $character = $json[$at];
            if ($character === '{') {
                $scopes[] = [];
            } elseif ($character === '[') {
                $scopes[] = null;
            } elseif ($character === '}' || $character === ']') {
                array_pop($scopes);
            } elseif ($character === '"') {
                $start = $at;
                for ($at++; $at < $length && $json[$at] !== '"'; $at++) {
                    if ($json[$at] === '\\') {
                        $at++;
                    }
                }
                $next = $at + 1;
                while ($next < $length && ctype_space($json[$next])) {
                    $next++;
                }
                $top = array_key_last($scopes);
                if ($top === null || $scopes[$top] === null || ($json[$next] ?? '') !== ':') {
                    continue;
                }
                try {
                    /** @var mixed $name */
                    $name = json_decode(substr($json, $start, $at - $start + 1), flags: JSON_THROW_ON_ERROR);
                } catch (JsonException) {
                    return false;
                }
                if (! is_string($name)) {
                    return false;
                }
                if (isset($scopes[$top][$name])) {
                    return true;
                }
                $scopes[$top][$name] = true;
            }
        }

        return false;
    }

    private function __construct()
    {
    }
}
