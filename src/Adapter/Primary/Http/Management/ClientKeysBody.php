<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Domain\Client\ClientJwk;
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\Shared\InvalidValue;
use Fig\Http\Message\StatusCodeInterface;
use JsonException;

/**
 * A client's `jwks` member as the domain's key set (docs/design/signed-authorization-requests.md §5.1),
 * for registering and updating a client alike.
 *
 * The contract has checked the shape (an object whose `keys` is an array of one to ten objects); the
 * domain decides what a key may be. Each key it refuses is pointed at (`/jwks/keys/2`), with the rule
 * it breaks and never the key, and a set refused as a whole (two keys with one `kid`, too large) at
 * `/jwks`.
 */
final class ClientKeysBody
{
    private function __construct()
    {
    }

    /**
     * The key set the body names; null when it names none (absent, or `null` to remove the keys); a
     * problem when the domain refuses it.
     */
    public static function read(JsonObject $body): ClientJwks|Problem|null
    {
        $set = $body->members('jwks');
        if ($set === null) {
            return null;
        }

        /** @var mixed $entries */
        $entries = $set['keys'] ?? null;
        if (! is_array($entries) || ! array_is_list($entries)) {
            return self::refused('/jwks', "A key set has a 'keys' array.");
        }

        $keys = [];
        $errors = [];
        /** @var mixed $entry */
        foreach ($entries as $index => $entry) {
            try {
                $keys[] = ClientJwk::fromArray(self::members($entry));
            } catch (InvalidValue $refusal) {
                $errors[] = ['pointer' => '/jwks/keys/' . $index, 'detail' => $refusal->getMessage()];
            }
        }
        if ($errors !== []) {
            return new Problem(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, ContractViolation::REFUSED, $errors);
        }

        try {
            return ClientJwks::of($keys);
        } catch (InvalidValue $refusal) {
            return self::refused('/jwks', $refusal->getMessage());
        }
    }

    /**
     * A key's members by name, its nested values as arrays.
     *
     * @return array<array-key, mixed>
     *
     * @throws InvalidValue When the entry is not an object.
     */
    private static function members(mixed $entry): array
    {
        if (! $entry instanceof \stdClass) {
            throw new InvalidValue('A key is a JSON object.');
        }

        try {
            /** @var mixed $members */
            $members = json_decode(json_encode($entry, JSON_THROW_ON_ERROR), true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new InvalidValue('A key is a JSON object.');
        }

        return is_array($members) ? $members : throw new InvalidValue('A key is a JSON object.');
    }

    private static function refused(string $pointer, string $detail): Problem
    {
        return new Problem(
            StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
            ContractViolation::REFUSED,
            [['pointer' => $pointer, 'detail' => $detail]],
        );
    }
}
