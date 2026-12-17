<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Redis;

use Clavia\Application\Port\LoginStateStore;
use Clavia\Domain\Authentication\LoginState;
use Clavia\Domain\Authentication\OrganizationChoice;
use Clavia\Domain\Authentication\PasskeySetup;
use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\OAuth2\LoginHint;
use Clavia\Domain\OAuth2\UiLocales;
use Clavia\Domain\Shared\InvalidValue;
use JsonException;

/**
 * Pending sign-ins in Redis, under `login-state:<digest of the handle>`.
 *
 * The handle is digested for the key, so reading Redis never yields something a
 * browser could present. Entries expire on their own; reading does not extend them.
 */
final readonly class RedisLoginStateStore implements LoginStateStore
{
    private const string PREFIX = 'login-state';

    /** The application a request was for, kept a day under its own key: the client's id and nothing else. */
    private const string APPLICATION_PREFIX = 'login-state-application';

    public function __construct(private RedisConnection $redis, private Keys $keys)
    {
    }

    #[\Override]
    public function put(#[\SensitiveParameter] string $handle, LoginState $state): void
    {
        $this->redis->client()->setex(
            $this->keys->forSecret(self::PREFIX, $handle),
            LoginState::LIFETIME_SECONDS,
            json_encode(
                [
                    'next_url' => $state->nextUrl,
                    'client_id' => $state->clientId?->value,
                    'ui_locales' => $state->uiLocales->toString(),
                    'login_hint' => $state->loginHint?->toString(),
                    'passkey_setup' => $state->passkeySetup?->value,
                    'organization_choice' => $state->organizationChoice === null ? null : [
                        'for' => $state->organizationChoice->for->value,
                        'pushed_request' => $state->organizationChoice->pushedRequest,
                    ],
                ],
                JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
            ),
        );
        if ($state->clientId !== null) {
            $this->redis->client()->setex(
                $this->keys->forSecret(self::APPLICATION_PREFIX, $handle),
                LoginState::APPLICATION_REMEMBERED_SECONDS,
                $state->clientId->value,
            );
        }
    }

    #[\Override]
    public function get(#[\SensitiveParameter] string $handle): ?LoginState
    {
        if ($handle === '') {
            return null;
        }

        $raw = $this->redis->client()->get($this->keys->forSecret(self::PREFIX, $handle));
        if (! is_string($raw)) {
            return null;
        }

        try {
            /** @var mixed $data */
            $data = json_decode($raw, true, flags: JSON_THROW_ON_ERROR);
            if (! is_array($data)) {
                return null;
            }

            /** @var mixed $nextUrl */
            $nextUrl = $data['next_url'] ?? null;
            /** @var mixed $clientId */
            $clientId = $data['client_id'] ?? null;

            /** @var mixed $uiLocales */
            $uiLocales = $data['ui_locales'] ?? null;
            /** @var mixed $loginHint */
            $loginHint = $data['login_hint'] ?? null;
            /** @var mixed $passkeySetup */
            $passkeySetup = $data['passkey_setup'] ?? null;
            /** @var mixed $choice */
            $choice = $data['organization_choice'] ?? null;

            return is_string($nextUrl)
                ? new LoginState(
                    $nextUrl,
                    is_string($clientId) ? ClientId::fromString($clientId) : null,
                    UiLocales::fromString(is_string($uiLocales) ? $uiLocales : null),
                    LoginHint::fromString(is_string($loginHint) ? $loginHint : null),
                    // A value this code does not know is a request held for nothing in particular.
                    is_string($passkeySetup) ? PasskeySetup::tryFrom($passkeySetup) : null,
                    self::organizationChoice($choice),
                )
                : null;
        } catch (JsonException | InvalidValue) {
            // An entry this code cannot read is an entry that is not there.
            return null;
        }
    }

    #[\Override]
    public function forget(#[\SensitiveParameter] string $handle): void
    {
        if ($handle !== '') {
            $this->redis->client()->del($this->keys->forSecret(self::PREFIX, $handle));
        }
    }

    #[\Override]
    public function applicationOf(#[\SensitiveParameter] string $handle): ?ClientId
    {
        if ($handle === '') {
            return null;
        }

        $raw = $this->redis->client()->get($this->keys->forSecret(self::APPLICATION_PREFIX, $handle));
        try {
            return is_string($raw) ? ClientId::fromString($raw) : null;
        } catch (InvalidValue) {
            return null;
        }
    }

    /** A choice read back; anything else than what {@see self::put()} writes is no choice. */
    private static function organizationChoice(mixed $choice): ?OrganizationChoice
    {
        if (! is_array($choice)) {
            return null;
        }
        /** @var mixed $for */
        $for = $choice['for'] ?? null;
        /** @var mixed $pushed */
        $pushed = $choice['pushed_request'] ?? null;

        return is_string($for) && is_string($pushed) && $pushed !== ''
            ? new OrganizationChoice(UserId::fromString($for), $pushed)
            : null;
    }
}
