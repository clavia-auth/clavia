<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Oidc\Keys;

use Clavia\Application\Port\SigningKeyStore;
use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\OAuth2\SignedAccessTokens;
use Clavia\Domain\Oidc\SigningKey;
use Clavia\Domain\Shared\Clock;

/**
 * A dry run of a signing key's revocation: `GET /api/v1/signing-keys/{kid}/revocation`, which the dashboard's revoke
 * dialog asks when it opens (docs/design/signing-key-rotation.md §5.2, §5.3). How many live access tokens revoking the
 * key now would revoke, and nothing changed.
 *
 * It asks what {@see RevokeSigningKey} and {@see RotateAndRevokeSigningKey} ask, the same way: the key's signing
 * window ({@see \Clavia\Domain\Oidc\SigningKey::signingWindow()}), then the repository's count over the very rule its
 * revocation applies ({@see AccessTokenRepository::countSignedBy()}). The tokens recorded with the key's `kid` are
 * counted exactly; those recorded before the `kid` was kept are estimated by the window. A key that never signed, and
 * a revoked one, whose revocation changes nothing, revoke none.
 *
 * On demand only: the list of keys never pays for this count.
 */
final readonly class PreviewSigningKeyRevocation
{
    public function __construct(
        private SigningKeyStore $keys,
        private AccessTokenRepository $tokens,
        private Clock $clock,
    ) {
    }

    /**
     * @throws SigningKeyNotFound When no key has that `kid`.
     */
    public function __invoke(string $kid): RevocationPreview
    {
        // The keys are few, and read without a lock: nothing is changed.
        $key = array_find($this->keys->all(), static fn (SigningKey $key): bool => $key->kid() === $kid)
            ?? throw SigningKeyNotFound::for($kid);

        $now = $this->clock->now();
        $window = $key->signingWindow($now);
        if ($window === null) {
            return new RevocationPreview($key, null, null, SignedAccessTokens::none());
        }
        if ($key->isRevoked()) {
            // Revoking it again changes nothing: what it signed was revoked with it.
            return new RevocationPreview($key, $window[0], $window[1], SignedAccessTokens::none());
        }

        return new RevocationPreview(
            $key,
            $window[0],
            $window[1],
            $this->tokens->countSignedBy($key->kid(), $window[0], $window[1], $now),
        );
    }
}
