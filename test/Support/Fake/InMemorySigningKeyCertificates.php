<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Application\Port\NoActiveSigningKey;
use Clavia\Application\Port\SigningKeyCertificates;
use Clavia\Application\Port\TokenSigner;
use Clavia\Domain\Oidc\PublicJwk;
use Clavia\Domain\Oidc\SigningKeyCertificate;
use DateTimeImmutable;

/**
 * A stand-in for the certificates: it keeps the port's rules (only the active and the next key are
 * certified, and a certificate never changes once given) without building one. Its "certificate" is a DER `SEQUENCE`
 * naming the key, which nothing but a test reads.
 */
final class InMemorySigningKeyCertificates implements SigningKeyCertificates
{
    use TenantPartitioned;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['certificates'];

    /** @var array<string, SigningKeyCertificate> By kid. */
    private array $certificates = [];

    private int $issued = 0;

    public function __construct(private readonly TokenSigner $signer)
    {
    }

    #[\Override]
    public function of(PublicJwk $key): ?SigningKeyCertificate
    {
        $this->partition();
        if (isset($this->certificates[$key->kid])) {
            return $this->certificates[$key->kid];
        }

        try {
            $active = $this->signer->activeKey()->kid;
        } catch (NoActiveSigningKey) {
            $active = null;
        }
        if ($key->kid !== $active && $key->kid !== $this->signer->nextKey()?->kid) {
            return null;
        }
        $body = sprintf('%s#%d', $key->kid, ++$this->issued);

        return $this->certificates[$key->kid] = SigningKeyCertificate::of(
            "\x30" . chr(strlen($body)) . $body,
            new DateTimeImmutable('2036-01-01T00:00:00Z'),
        );
    }
}
