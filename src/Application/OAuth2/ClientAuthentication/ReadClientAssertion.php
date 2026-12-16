<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2\ClientAuthentication;

use Clavia\Application\Oidc\Discovery\ProviderMetadata;
use Clavia\Application\Port\ClientAssertionReplayCache;
use Clavia\Application\Port\ClientAssertionVerifier;
use Clavia\Application\Port\ClientKeySets;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\Client\Client;
use Clavia\Domain\Client\ClientAssertionClaims;
use Clavia\Domain\Client\ClientAssertionRefusal;
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectAlgorithm;
use Clavia\Domain\Shared\Base64Url;
use Clavia\Domain\Shared\Clock;
use JsonException;

/**
 * The one door a client assertion goes through (`private_key_jwt`, OIDC Core §9, RFC 7523 §2.2 and §3;
 * docs/design/multi-tenancy-organisations.md §5.6), as
 * {@see \Clavia\Application\OAuth2\RequestObject\ReadRequestObject} is a request object's.
 *
 * Its audience is this server's issuer, or the URL of the endpoint it is sent to: the token endpoint's always
 * (OIDC Core §9), another's where a specification says so. The client is named by the assertion's own `iss`,
 * read before anything is verified only to know whose keys to verify it with; then the signature with that
 * client's keys (a `jwks_uri` read again, at most once a minute, for a `kid` it lacks), then the claims, and the
 * `jti` spent last, so a forgery spends nothing.
 */
final readonly class ReadClientAssertion
{
    /** The type a client assertion is sent as (RFC 7523 §2.2). */
    public const string ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    /** The largest assertion read: far beyond any, small enough to bound the work a forgery causes. */
    public const int MAX_BYTES = 8192;

    /** @param positive-int $maxLifetime `CLAVIA_CLIENT_ASSERTION_LIFETIME`, seconds. */
    public function __construct(
        private ClientAssertionVerifier $verifier,
        private ClientKeySets $keySets,
        private ClientAssertionReplayCache $replays,
        private CurrentHosts $tenant,
        private Clock $clock,
        private int $maxLifetime,
    ) {
    }

    /**
     * The client id an assertion says it comes from (`iss`), unverified; null when it cannot be read as one.
     */
    public static function issuerOf(string $assertion): ?string
    {
        $parts = explode('.', $assertion);
        if (count($parts) !== 3 || strlen($assertion) > self::MAX_BYTES) {
            return null;
        }
        try {
            /** @var mixed $claims */
            $claims = json_decode(Base64Url::decode($parts[1]), true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException | \Throwable) {
            return null;
        }
        /** @var mixed $issuer */
        $issuer = is_array($claims) ? ($claims['iss'] ?? null) : null;

        return is_string($issuer) && $issuer !== '' ? $issuer : null;
    }

    /**
     * Null when `$assertion` authenticates `$client`; otherwise why not, for the log.
     *
     * @param list<string> $endpoints The paths besides the token endpoint's whose URL may be the assertion's `aud`:
     *                                the endpoint it was sent to, where a specification says so (RFC 9126 §2).
     */
    public function __invoke(Client $client, string $assertion, array $endpoints = []): ?ClientAssertionRefusal
    {
        if (strlen($assertion) > self::MAX_BYTES) {
            return ClientAssertionRefusal::Malformed;
        }
        $keys = $this->keysOf($client);
        if ($keys instanceof ClientAssertionRefusal) {
            return $keys;
        }
        $allowed = RequestObjectAlgorithm::cases();
        $claims = $this->verifier->verify($assertion, $keys, $allowed);
        if ($claims === ClientAssertionRefusal::UnknownKey && $client->jwksUri !== null) {
            $fresh = $this->keySets->refreshed($client->jwksUri);
            if ($fresh !== null) {
                $claims = $this->verifier->verify($assertion, $fresh, $allowed);
            }
        }
        if ($claims instanceof ClientAssertionRefusal) {
            return $claims;
        }

        $now = $this->clock->now();
        $issuer = $this->tenant->hosts()->issuer;
        $audiences = [
            $issuer,
            ...array_map(
                static fn (string $path): string => $issuer . $path,
                [ProviderMetadata::TOKEN_ENDPOINT, ...$endpoints],
            ),
        ];
        $checked = ClientAssertionClaims::check($claims, $client->id, $audiences, $now, $this->maxLifetime);
        if ($checked instanceof ClientAssertionRefusal) {
            return $checked;
        }
        $remaining = $checked->expiresAt->getTimestamp() - $now->getTimestamp();
        $ttl = max(1, $remaining + ClientAssertionClaims::LEEWAY_SECONDS);

        return $this->replays->claim($client->id, $checked->jti, $ttl) ? null : ClientAssertionRefusal::Replayed;
    }

    private function keysOf(Client $client): ClientJwks|ClientAssertionRefusal
    {
        if ($client->jwks !== null) {
            return $client->jwks;
        }
        if ($client->jwksUri === null) {
            return ClientAssertionRefusal::UnknownKey;
        }

        return $this->keySets->current($client->jwksUri) ?? ClientAssertionRefusal::KeysUnavailable;
    }
}
