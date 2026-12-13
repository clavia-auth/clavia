<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Client;

use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use Clavia\Domain\Shared\InvalidValue;
use JsonException;

/**
 * The public keys a client registered with this server, a JSON Web Key Set (RFC 7517 §5; RFC 7591
 * §2 `jwks`): what verifies the request objects it signs (docs/design/signed-authorization-requests.md
 * §4).
 *
 * One to ten keys, at most 16 KiB as stored, and no two with the same `kid`, so a `kid` names one
 * key. Keys without a `kid` are allowed; a request object may then be verified without one only when
 * exactly one key suits its algorithm ({@see keyFor()}).
 */
final readonly class ClientJwks
{
    public const int MAX_KEYS = 10;
    public const int MAX_BYTES = 16384;

    /**
     * @param non-empty-list<ClientJwk> $keys
     */
    private function __construct(public array $keys)
    {
    }

    /**
     * @param list<ClientJwk> $keys
     *
     * @throws InvalidValue
     */
    public static function of(array $keys): self
    {
        if ($keys === [] || count($keys) > self::MAX_KEYS) {
            throw new InvalidValue('A client registers one to ten keys.');
        }

        $kids = array_map(static fn(ClientJwk $key): ?string => $key->kid(), $keys)
                |> array_filter(...)
                |> array_values(...);
        if (count($kids) !== count(array_unique($kids))) {
            throw new InvalidValue("No two of a client's keys have the same 'kid'.");
        }

        $set = new self($keys);
        if (strlen($set->toJson()) > self::MAX_BYTES) {
            throw new InvalidValue("A client's keys take at most 16 KiB.");
        }

        return $set;
    }

    /**
     * A set as stored: `{"keys": [...]}`.
     *
     * @throws InvalidValue
     */
    public static function fromJson(string $json): self
    {
        try {
            /** @var mixed $set */
            $set = json_decode($json, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new InvalidValue('A key set is a JSON object.');
        }
        if (! is_array($set) || ! isset($set['keys']) || ! is_array($set['keys']) || ! array_is_list($set['keys'])) {
            throw new InvalidValue("A key set is a JSON object with a 'keys' array.");
        }

        return self::of(array_map(
            static fn (mixed $key): ClientJwk => is_array($key)
                ? ClientJwk::fromArray($key)
                : throw new InvalidValue('A key is a JSON object.'),
            $set['keys'],
        ));
    }

    /**
     * The key a signature by `$algorithm` is verified with: the one `$kid` names, if it suits the
     * algorithm; without a `kid`, the only key that suits it. Null when there is none, or several
     * to choose from: keys are never tried in turn, which would multiply the work a forged
     * signature causes.
     */
    public function keyFor(?string $kid, RequestObjectAlgorithm $algorithm): ?ClientJwk
    {
        if ($kid !== null) {
            $named = array_find($this->keys, static fn (ClientJwk $key): bool => $key->kid() === $kid);

            return $named !== null && $named->suits($algorithm) ? $named : null;
        }

        $suitable = array_values(
            array_filter($this->keys, static fn (ClientJwk $key): bool => $key->suits($algorithm)),
        );

        return count($suitable) === 1 ? $suitable[0] : null;
    }

    /** Whether at least one key could verify a signature by `$algorithm`. */
    public function hasKeyFor(RequestObjectAlgorithm $algorithm): bool
    {
        return array_any($this->keys, static fn (ClientJwk $key): bool => $key->suits($algorithm));
    }

    /**
     * @return array{keys: list<array<string, string|list<string>>>}
     */
    public function toArray(): array
    {
        return ['keys' => array_map(static fn (ClientJwk $key): array => $key->toArray(), $this->keys)];
    }

    public function toJson(): string
    {
        return json_encode($this->toArray(), JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }
}
