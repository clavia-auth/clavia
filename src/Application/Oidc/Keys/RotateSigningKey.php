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
use Clavia\Domain\Oidc\Event\SigningKeyRotated;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Shared\Clock;

/**
 * Replace the active signing key: `clavia keys:rotate`, `POST /api/v1/signing-keys/rotate`
 * (docs/design/signing-key-rotation.md §5.1).
 *
 * The next key takes over from the moment the transaction commits, so a relying party that pinned it
 * ahead of time already has it; the outgoing key stops signing at the same moment and stays in the
 * JWKS for the grace period, so every token it signed keeps verifying until it expires; and a new next
 * key is made, published at once. On a server with no next key yet, a fresh key takes over instead, as
 * a relying party that refetches the JWKS on an unknown `kid` (OIDC Core §10.1.1) expects.
 *
 * The active key, then the next key, are locked first: two rotations at once cannot both retire one
 * or promote the other, and the database refuses a second active or next key besides.
 *
 * The keys' certificates are asked for once the transaction has committed: the new next key's is
 * built then, and the new active key's already was if anything asked while it was next.
 */
final readonly class RotateSigningKey
{
    /**
     * @param positive-int $graceSeconds How long the outgoing key stays published: {@see self::grace()}.
     */
    public function __construct(
        private SigningKeyStore $keys,
        private TransactionManager $transactions,
        private Clock $clock,
        private SigningAlgorithm $algorithm,
        private int $graceSeconds,
        private DomainEvents $events,
        private SigningKeyCertificates $certificates,
    ) {
    }

    /**
     * How long a retired key stays published: twice the longest lifetime of anything
     * the server signs, for clock skew between it and relying parties, plus a day for
     * JWKS documents cached along the way and for ID tokens presented again later as an
     * `id_token_hint`.
     *
     * @param positive-int $longestTokenLifetime Seconds.
     *
     * @return positive-int Seconds.
     */
    public static function grace(int $longestTokenLifetime): int
    {
        return $longestTokenLifetime * 2 + 86_400;
    }

    public function __invoke(): Rotation
    {
        /** @var Rotation $rotation */
        $rotation = $this->transactions->transactional(function (): Rotation {
            $now = $this->clock->now();

            $outgoing = $this->keys->lockActive();
            $incoming = $this->keys->lockNext();
            if ($outgoing !== null) {
                $outgoing->retire($now, $this->graceSeconds);
                $this->keys->save($outgoing);
            }

            // The key relying parties have seen published takes over; with none (a server upgraded
            // before next keys existed), a fresh key does, at once, as rotations always did.
            if ($incoming !== null) {
                $incoming->promote($now);
                $this->keys->save($incoming);
            } else {
                $incoming = $this->keys->create($this->algorithm, $now);
            }
            $next = $this->keys->prepare($this->algorithm, $now);
            $this->events->dispatch(new SigningKeyRotated($incoming, $outgoing, $next));

            return new Rotation($incoming, $outgoing, $next);
        });

        return new Rotation(
            $rotation->active,
            $rotation->retired,
            $rotation->next,
            $this->certificates->of($rotation->active->publicJwk),
            $rotation->retired === null ? null : $this->certificates->of($rotation->retired->publicJwk),
            $this->certificates->of($rotation->next->publicJwk),
        );
    }
}
