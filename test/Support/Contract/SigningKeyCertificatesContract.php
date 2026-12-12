<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Contract;

use Clavia\Application\Port\SigningKeyCertificates;
use Clavia\Domain\Oidc\SigningAlgorithm;
use ClaviaTest\Support\Fake\InMemorySigningKeys;
use PHPUnit\Framework\Attributes\Test;

/**
 * What every {@see SigningKeyCertificates} must do: certify the active key, once, and keep what it gave
 * whatever the key becomes. Each implementation's test hands it the signing backend it was built on.
 */
trait SigningKeyCertificatesContract
{
    abstract protected function signingKeys(): InMemorySigningKeys;

    abstract protected function certificates(): SigningKeyCertificates;

    #[Test]
    public function theActiveKeyIsCertifiedOnceAndForAll(): void
    {
        $key = $this->signingKeys()->create(SigningAlgorithm::RS256, new \DateTimeImmutable('2026-03-04T09:00:00Z'));

        $certificate = $this->certificates()->of($key->publicJwk);

        self::assertNotNull($certificate);
        self::assertSame($certificate->der(), $this->certificates()->of($key->publicJwk)?->der());
    }

    #[Test]
    public function theNextKeyIsCertifiedBeforeItSignsAndKeepsItOncePromoted(): void
    {
        $now = new \DateTimeImmutable('2026-03-04T09:00:00Z');
        $active = $this->signingKeys()->create(SigningAlgorithm::RS256, $now);
        $next = $this->signingKeys()->prepare(SigningAlgorithm::RS256, $now);

        $certificate = $this->certificates()->of($next->publicJwk);
        self::assertNotNull($certificate, 'A relying party that pins certificates can add it ahead of the rotation.');

        $active->retire($now, 3600);
        $this->signingKeys()->save($active);
        $next->promote($now);
        $this->signingKeys()->save($next);

        self::assertSame($certificate->der(), $this->certificates()->of($next->publicJwk)?->der());
    }

    #[Test]
    public function aKeyThatIsNotActiveIsNotCertified(): void
    {
        $now = new \DateTimeImmutable('2026-03-04T09:00:00Z');
        $old = $this->signingKeys()->create(SigningAlgorithm::RS256, $now);
        $old->retire($now, 3600);
        $this->signingKeys()->save($old);

        self::assertNull($this->certificates()->of($old->publicJwk), 'Retired before anything asked: it cannot sign.');

        $this->signingKeys()->create(SigningAlgorithm::RS256, $now);
        self::assertNull($this->certificates()->of($old->publicJwk));
    }

    #[Test]
    public function withNoActiveKeyNothingIsCertified(): void
    {
        $now = new \DateTimeImmutable('2026-03-04T09:00:00Z');
        $key = $this->signingKeys()->create(SigningAlgorithm::RS256, $now);
        $key->retire($now, 3600);
        $this->signingKeys()->save($key);

        self::assertNull($this->certificates()->of($key->publicJwk));
    }

    #[Test]
    public function aRetiredKeyKeepsTheCertificateItWasGiven(): void
    {
        $now = new \DateTimeImmutable('2026-03-04T09:00:00Z');
        $key = $this->signingKeys()->create(SigningAlgorithm::RS256, $now);
        $given = $this->certificates()->of($key->publicJwk);
        self::assertNotNull($given);

        $key->retire($now, 3600);
        $this->signingKeys()->save($key);
        $this->signingKeys()->create(SigningAlgorithm::RS256, $now);

        self::assertSame($given->der(), $this->certificates()->of($key->publicJwk)?->der());
    }
}
