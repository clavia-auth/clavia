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
use Clavia\Domain\Oidc\Event\SigningKeyCreated;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Oidc\SigningKey;
use Clavia\Domain\Shared\Clock;

/**
 * Create the first signing key: `clavia keys:generate`.
 *
 * Refuses when a key is already active. Replacing an active key is a rotation, and a
 * rotation keeps the outgoing key published; "generate" doing it silently would
 * withdraw a key that live tokens still name.
 *
 * A next key is made beside it, published to be promoted by the first rotation
 * (docs/design/signing-key-rotation.md). Both are certified once the transaction has committed.
 */
final readonly class GenerateSigningKey
{
    public function __construct(
        private SigningKeyStore $keys,
        private TransactionManager $transactions,
        private Clock $clock,
        private SigningAlgorithm $algorithm,
        private DomainEvents $events,
        private SigningKeyCertificates $certificates,
    ) {
    }

    /**
     * @throws SigningKeyAlreadyActive
     */
    public function __invoke(): SigningKey
    {
        /** @var array{SigningKey, SigningKey|null} $made */
        $made = $this->transactions->transactional(function (): array {
            $active = $this->keys->lockActive();
            if ($active !== null) {
                throw SigningKeyAlreadyActive::for($active);
            }

            $now = $this->clock->now();
            $key = $this->keys->create($this->algorithm, $now);
            $this->events->dispatch(new SigningKeyCreated($key));
            $next = null;
            if ($this->keys->lockNext() === null) {
                $next = $this->keys->prepare($this->algorithm, $now);
                $this->events->dispatch(new SigningKeyCreated($next));
            }

            return [$key, $next];
        });
        [$key, $next] = $made;
        // The certificates are kept, for the JWKS and the Management API to read.
        $this->certificates->of($key->publicJwk);
        if ($next !== null) {
            $this->certificates->of($next->publicJwk);
        }

        return $key;
    }
}
