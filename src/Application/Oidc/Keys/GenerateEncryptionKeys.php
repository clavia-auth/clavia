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
use Clavia\Domain\Oidc\EncryptionKey;
use Clavia\Domain\Oidc\Event\EncryptionKeyCreated;
use Clavia\Domain\Shared\Clock;

/**
 * Make the first encryption key: `clavia encryption-keys:generate` (docs/design/encrypted-request-objects.md §5.1).
 * A next key is made beside it when there is none, published to be promoted by the first rotation.
 *
 * Refuses when a key is already active: replacing it is a rotation, which keeps it decrypting for its grace;
 * "generate" doing it silently would leave objects encrypted to it unreadable.
 */
final readonly class GenerateEncryptionKeys
{
    public function __construct(
        private EncryptionKeyStore $keys,
        private TransactionManager $transactions,
        private Clock $clock,
        private DomainEvents $events,
    ) {
    }

    /**
     * @throws EncryptionKeyAlreadyActive
     */
    public function __invoke(): EncryptionKey
    {
        /** @var EncryptionKey $key */
        $key = $this->transactions->transactional(function (): EncryptionKey {
            $active = $this->keys->lockActive();
            if ($active !== null) {
                throw EncryptionKeyAlreadyActive::for($active);
            }
            $now = $this->clock->now();
            $key = $this->keys->create($now);
            $this->events->dispatch(new EncryptionKeyCreated($key));
            if ($this->keys->lockNext() === null) {
                $this->events->dispatch(new EncryptionKeyCreated($this->keys->prepare($now)));
            }

            return $key;
        });

        return $key;
    }
}
