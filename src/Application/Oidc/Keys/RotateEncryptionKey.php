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
use Clavia\Application\Port\EncryptionKeyStore;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Oidc\Event\EncryptionKeyRotated;
use Clavia\Domain\Shared\Clock;

/**
 * Replace the active encryption key: `clavia encryption-keys:rotate`, `POST /api/v1/encryption-keys/rotate`
 * (docs/design/encrypted-request-objects.md §5.1).
 *
 * The next key, which clients have seen published, becomes the active one; the outgoing key leaves the JWKS and still
 * decrypts for the grace (`CLAVIA_ENCRYPTION_KEY_GRACE_DAYS`), for objects encrypted to the JWKS a client had cached;
 * a new next key is made. With no next key, a fresh one takes over. Apart from the signing keys' rotation: the two
 * answer to different parties, and a reason to rotate one is no reason to rotate the other.
 *
 * The active key, then the next key, are locked first: two rotations at once cannot both retire one or promote the
 * other, and the database refuses a second active or next key besides.
 */
final readonly class RotateEncryptionKey
{
    /**
     * @param positive-int $graceSeconds How long the outgoing key still decrypts.
     */
    public function __construct(
        private EncryptionKeyStore $keys,
        private TransactionManager $transactions,
        private Clock $clock,
        private int $graceSeconds,
        private DomainEvents $events,
    ) {
    }

    public function __invoke(): EncryptionRotation
    {
        /** @var EncryptionRotation $rotation */
        $rotation = $this->transactions->transactional(function (): EncryptionRotation {
            $now = $this->clock->now();
            $outgoing = $this->keys->lockActive();
            $incoming = $this->keys->lockNext();
            if ($outgoing !== null) {
                $outgoing->retire($now, $this->graceSeconds);
                $this->keys->save($outgoing);
            }
            if ($incoming !== null) {
                $incoming->promote($now);
                $this->keys->save($incoming);
            } else {
                $incoming = $this->keys->create($now);
            }
            $next = $this->keys->prepare($now);
            $this->events->dispatch(new EncryptionKeyRotated($incoming, $outgoing, $next));

            return new EncryptionRotation($incoming, $outgoing, $next);
        });

        return $rotation;
    }
}
