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
use Clavia\Domain\Oidc\Event\SigningKeyCreated;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Oidc\SigningKey;
use Clavia\Domain\Shared\Clock;

/**
 * Make a next key when there is none: `clavia keys:generate --next`, `POST /api/v1/signing-keys/next`
 * (docs/design/signing-key-rotation.md §5.1.1).
 *
 * For a server upgraded with an active key and no next one: the key is published, with its
 * certificate, so relying parties that pin keys can add it before the next rotation promotes it.
 * Nothing makes one on its own: a key that appears by accident is one nobody knows to back up.
 */
final readonly class PrepareNextSigningKey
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
     * @throws NextSigningKeyAlreadyPrepared
     * @throws EncryptionUnavailable
     */
    public function __invoke(): ListedSigningKey
    {
        /** @var SigningKey $key */
        $key = $this->transactions->transactional(function (): SigningKey {
            $next = $this->keys->lockNext();
            if ($next !== null) {
                throw NextSigningKeyAlreadyPrepared::for($next);
            }

            $key = $this->keys->prepare($this->algorithm, $this->clock->now());
            $this->events->dispatch(new SigningKeyCreated($key));

            return $key;
        });

        return new ListedSigningKey($key, true, $this->certificates->of($key->publicJwk));
    }
}
