<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Shared;

use JsonException;
use stdClass;

/**
 * The rules of a JSON object operators keep about something (an account's `app_metadata`, an organisation's
 * metadata): facts claim mappings may copy into tokens, so bounded where written to keep a token carriable, and kept
 * as canonical JSON, so `{}` stays an object and the same metadata reads back the same from `jsonb`, which reorders
 * keys.
 *
 * {@see MAX_BYTES} encoded, {@see MAX_DEPTH} levels of objects and lists, keys of {@see KEY_PATTERN} at every level.
 */
final class OperatorMetadata
{
    public const int MAX_BYTES = 16_384;

    /** An object of scalars is one level; each object or list inside it adds one. */
    public const int MAX_DEPTH = 5;

    public const string KEY_PATTERN = '/^[A-Za-z0-9_-]{1,64}$/D';

    private function __construct()
    {
    }

    /**
     * The canonical JSON of an object held to the bounds. `$what` names it in a refusal ("The application
     * metadata"), which says the rule broken and never the value.
     *
     * @return non-empty-string
     *
     * @throws InvalidValue
     */
    public static function canonical(string $json, string $what): string
    {
        try {
            /** @var mixed $decoded */
            $decoded = json_decode($json, false, 64, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new InvalidValue($what . ' is not valid JSON.');
        }
        if (! $decoded instanceof stdClass) {
            throw new InvalidValue($what . ' is a JSON object.');
        }
        if (self::depthOf($decoded) > self::MAX_DEPTH) {
            throw new InvalidValue(sprintf('%s nests at most %d levels.', $what, self::MAX_DEPTH));
        }
        self::checkKeys($decoded, $what);
        $canonical = CanonicalJson::encode($decoded);
        if (strlen($canonical) > self::MAX_BYTES) {
            throw new InvalidValue(sprintf('%s is at most %d bytes.', $what, self::MAX_BYTES));
        }

        return $canonical;
    }

    private static function depthOf(mixed $value): int
    {
        if (! $value instanceof stdClass && ! is_array($value)) {
            return 0;
        }
        $deepest = 0;
        /** @var mixed $item */
        foreach ($value instanceof stdClass ? get_object_vars($value) : $value as $item) {
            $deepest = max($deepest, self::depthOf($item));
        }

        return 1 + $deepest;
    }

    /** @throws InvalidValue */
    private static function checkKeys(mixed $value, string $what): void
    {
        if ($value instanceof stdClass) {
            /** @var mixed $item */
            foreach (get_object_vars($value) as $key => $item) {
                if (preg_match(self::KEY_PATTERN, (string) $key) !== 1) {
                    throw new InvalidValue(
                        'The keys of ' . lcfirst($what) . ' are 1 to 64 letters, digits, "_" or "-".',
                    );
                }
                self::checkKeys($item, $what);
            }
        } elseif (is_array($value)) {
            /** @var mixed $item */
            foreach ($value as $item) {
                self::checkKeys($item, $what);
            }
        }
    }
}
