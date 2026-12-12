<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Oidc\Keys;

use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\EncryptionUnavailable;
use Clavia\Application\Port\SigningKeyCertificates;
use Clavia\Application\Port\SigningKeyStore;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\Oidc\Event\SigningKeyRevoked;
use Clavia\Domain\Oidc\Event\SigningKeyRotated;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Oidc\SigningKey;
use Clavia\Domain\Shared\Clock;
use DateTimeImmutable;

/**
 * Replace a signing key that may be compromised: `clavia keys:rotate --revoke`,
 * `POST /api/v1/signing-keys/rotate` with `{"revoke": true}` (docs/design/signing-key-rotation.md §5.2).
 *
 * In one transaction:
 *
 * - a **fresh** key becomes active, never the next key: whatever exposed the active key (a backup with the
 *   encryption key, a host) exposed the next one as well, sealed in the same table under the same key;
 * - the active key and the next key are **revoked**: out of the JWKS at once, never published again;
 * - a new next key is made;
 * - every JWT access token the revoked active key signed is revoked, so introspection, userinfo and the
 *   Management API refuse them from the commit on. ID tokens it signed fail at end-session on their own:
 *   they are verified against the published keys.
 *
 * Sessions and refresh tokens are left alone (§10.2): a signing key authenticates no session, and the next
 * tokens a refresh brings are signed by the fresh key. A relying party that cached the JWKS keeps the
 * revoked key until its copy expires; nothing a server says can reach into a cache.
 */
final readonly class RotateAndRevokeSigningKey
{
    public function __construct(
        private SigningKeyStore $keys,
        private AccessTokenRepository $tokens,
        private TransactionManager $transactions,
        private Clock $clock,
        private SigningAlgorithm $algorithm,
        private DomainEvents $events,
        private SigningKeyCertificates $certificates,
    ) {
    }

    /**
     * @throws NoSigningKeyToRevoke When no key is active.
     * @throws EncryptionUnavailable
     */
    public function __invoke(): Rotation
    {
        /** @var Rotation $rotation */
        $rotation = $this->transactions->transactional(function (): Rotation {
            $now = $this->clock->now();

            $active = $this->keys->lockActive() ?? throw NoSigningKeyToRevoke::create();
            $next = $this->keys->lockNext();
            $revoked = [$active, ...($next === null ? [] : [$next])];
            $signed = [];
            foreach ($revoked as $key) {
                $key->revoke($now);
                $this->keys->save($key);
                $signed[] = $this->revokeWhatItSigned($key, $now);
            }

            $fresh = $this->keys->create($this->algorithm, $now);
            $newNext = $this->keys->prepare($this->algorithm, $now);
            $this->events->dispatch(new SigningKeyRotated($fresh, null, $newNext, true));
            foreach ($revoked as $index => $key) {
                $this->events->dispatch(new SigningKeyRevoked($key, true, $signed[$index]));
            }

            return new Rotation($fresh, null, $newNext, revoked: $revoked);
        });

        return new Rotation(
            $rotation->active,
            null,
            $rotation->next,
            $this->certificates->of($rotation->active->publicJwk),
            null,
            $this->certificates->of($rotation->next->publicJwk),
            $rotation->revoked,
        );
    }

    /** The JWT access tokens `$key` signed, revoked; none for a next key, which never signed one. */
    private function revokeWhatItSigned(SigningKey $key, DateTimeImmutable $now): int
    {
        $activatedAt = $key->activatedAt();

        return $activatedAt === null
            ? 0
            : $this->tokens->revokeSignedBy($key->kid(), $activatedAt, $key->retiredAt() ?? $now, $now);
    }
}
