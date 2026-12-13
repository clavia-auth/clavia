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
 * Make a next encryption key for a server that has none: `clavia encryption-keys:generate --next`,
 * `POST /api/v1/encryption-keys/next`. It is published at once, so clients can encrypt to it ahead of the rotation
 * that promotes it.
 */
final readonly class PrepareNextEncryptionKey
{
    public function __construct(
        private EncryptionKeyStore $keys,
        private TransactionManager $transactions,
        private Clock $clock,
        private DomainEvents $events,
    ) {
    }

    /**
     * @throws NextEncryptionKeyAlreadyPrepared
     */
    public function __invoke(): EncryptionKey
    {
        /** @var EncryptionKey $key */
        $key = $this->transactions->transactional(function (): EncryptionKey {
            $next = $this->keys->lockNext();
            if ($next !== null) {
                throw NextEncryptionKeyAlreadyPrepared::for($next);
            }
            $key = $this->keys->prepare($this->clock->now());
            $this->events->dispatch(new EncryptionKeyCreated($key));

            return $key;
        });

        return $key;
    }
}
