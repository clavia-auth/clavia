<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Secondary\Signing;

use Clavia\Adapter\Secondary\Signing\Jose\JoseRequestObjectDecrypter;
use Clavia\Application\Port\RequestObjectDecrypter;
use Clavia\Domain\Oidc\EncryptionJwk;
use ClaviaTest\Support\Contract\RequestObjectDecrypterContract;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryEncryptionKeys;
use PHPUnit\Framework\TestCase;

/** The adapter on `web-token/jwt-library`, with real keys behind the {@see InMemoryEncryptionKeys} double. */
final class JoseRequestObjectDecrypterTest extends TestCase
{
    use RequestObjectDecrypterContract;

    private const int GRACE = 3600;

    private FrozenClock $clock;
    private InMemoryEncryptionKeys $keys;
    private EncryptionJwk $active;

    #[\Override]
    protected function setUp(): void
    {
        $this->clock = new FrozenClock();
        $this->keys = new InMemoryEncryptionKeys($this->clock);
        $this->active = $this->keys->create($this->clock->now())->publicJwk;
    }

    #[\Override]
    protected function decrypter(): RequestObjectDecrypter
    {
        return new JoseRequestObjectDecrypter($this->keys);
    }

    #[\Override]
    protected function activeKey(): EncryptionJwk
    {
        return $this->active;
    }

    #[\Override]
    protected function retireActiveKeyAndWait(int $seconds): void
    {
        $active = $this->keys->lockActive();
        if ($active !== null) {
            $active->retire($this->clock->now(), self::GRACE);
            $this->keys->save($active);
        }
        $this->clock->advance($seconds);
    }

    #[\Override]
    protected function graceSeconds(): int
    {
        return self::GRACE;
    }
}
