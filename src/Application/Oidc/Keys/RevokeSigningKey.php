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
use Clavia\Application\Port\SigningKeyCertificates;
use Clavia\Application\Port\SigningKeyStore;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\Oidc\Event\SigningKeyRevoked;
use Clavia\Domain\Oidc\SigningKey;
use Clavia\Domain\Shared\Clock;

/**
 * Withdraw a retired signing key at once: `clavia keys:revoke <kid>`,
 * `POST /api/v1/signing-keys/{kid}/revoke` (docs/design/signing-key-rotation.md §5.3).
 *
 * For a key found compromised after it was rotated away normally: it leaves the JWKS now rather than at
 * the end of its grace, and every JWT access token it signed is revoked, in one transaction. The active and
 * the next key are refused: revoking either alone would leave nothing to sign with, or promote a key the
 * same compromise exposed; *rotate and revoke* replaces them ({@see RotateAndRevokeSigningKey}). A revoked
 * key is revoked already: nothing changes, and nothing is recorded again.
 */
final readonly class RevokeSigningKey
{
    public function __construct(
        private SigningKeyStore $keys,
        private AccessTokenRepository $tokens,
        private TransactionManager $transactions,
        private Clock $clock,
        private DomainEvents $events,
        private SigningKeyCertificates $certificates,
    ) {
    }

    /**
     * @param non-empty-string $kid
     *
     * @throws SigningKeyNotFound When no key has that `kid`.
     * @throws SigningKeyStillInUse When it is the active or the next key.
     */
    public function __invoke(string $kid): ListedSigningKey
    {
        /** @var SigningKey $key */
        $key = $this->transactions->transactional(function () use ($kid): SigningKey {
            $key = $this->keys->lockByKid($kid) ?? throw SigningKeyNotFound::for($kid);
            if ($key->isActive() || $key->isNext()) {
                throw SigningKeyStillInUse::for($key);
            }
            if ($key->isRevoked()) {
                return $key;
            }

            $now = $this->clock->now();
            $activatedAt = $key->activatedAt();
            $retiredAt = $key->retiredAt();
            $key->revoke($now);
            $this->keys->save($key);
            $tokens = $activatedAt === null || $retiredAt === null
                ? 0
                : $this->tokens->revokeSignedBy($kid, $activatedAt, $retiredAt, $now);
            $this->events->dispatch(new SigningKeyRevoked($key, false, $tokens));

            return $key;
        });

        return new ListedSigningKey($key, false, $this->certificates->of($key->publicJwk));
    }
}
