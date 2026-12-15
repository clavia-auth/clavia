<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Secondary\Signing;

use Clavia\Adapter\Secondary\Signing\X509\RsaPublicKey;
use Clavia\Adapter\Secondary\Signing\X509\SelfSignedSigningKeyCertificates;
use Clavia\Application\Port\SigningFailed;
use Clavia\Application\Port\SigningKeyCertificates;
use Clavia\Application\Port\SigningKeyReference;
use Clavia\Application\Port\TokenSigner;
use Clavia\Domain\Oidc\SigningAlgorithm;
use ClaviaTest\Support\Contract\SigningKeyCertificatesContract;
use ClaviaTest\Support\Fake\FixedHosts;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemorySigningKeyCertificateStore;
use ClaviaTest\Support\Fake\InMemorySigningKeys;
use ClaviaTest\Support\Fake\SeededRandomSource;
use ClaviaTest\Support\RecordingLogger;
use PHPUnit\Framework\TestCase;

/**
 * Token signing keys' certificates, built through the signer: RFC 5280 certificates OpenSSL reads, each
 * signed by the key it holds.
 */
final class SelfSignedSigningKeyCertificatesTest extends TestCase
{
    use SigningKeyCertificatesContract;

    private FrozenClock $clock;
    private InMemorySigningKeys $keys;
    private InMemorySigningKeyCertificateStore $store;
    private RecordingLogger $logger;

    #[\Override]
    protected function setUp(): void
    {
        $this->clock = new FrozenClock('2026-03-04T09:00:00.250000Z');
        $this->keys = new InMemorySigningKeys($this->clock);
        $this->store = new InMemorySigningKeyCertificateStore();
        $this->logger = new RecordingLogger();
    }

    #[\Override]
    protected function signingKeys(): InMemorySigningKeys
    {
        return $this->keys;
    }

    #[\Override]
    protected function certificates(): SigningKeyCertificates
    {
        return $this->certificatesSignedBy($this->keys);
    }

    public function testTheCertificateHoldsTheKeyAndIsSignedByIt(): void
    {
        $key = $this->keys->create(SigningAlgorithm::RS256, $this->clock->now());

        $certificate = $this->certificates()->of($key->publicJwk);

        self::assertNotNull($certificate);
        $publicKey = RsaPublicKey::fromJwk($key->publicJwk);
        self::assertSame(1, openssl_x509_verify($certificate->pem(), $publicKey), 'Self-signed, by this key.');
        $held = openssl_pkey_get_public($certificate->pem());
        self::assertNotFalse($held);
        self::assertSame($key->kid(), RsaPublicKey::kid((string) (openssl_pkey_get_details($held)['key'] ?? '')));

        /** @var array{version: int, subject: array{CN: string}, issuer: array{CN: string}, serialNumberHex: string,
         *     signatureTypeSN: string, validFrom_time_t: int, validTo_time_t: int,
         *     extensions: array{keyUsage: string}}|false $parsed */
        $parsed = openssl_x509_parse($certificate->pem());
        self::assertIsArray($parsed);
        self::assertSame(2, $parsed['version'], 'v3.');
        self::assertSame('auth.clavia.test', $parsed['subject']['CN']);
        self::assertSame('auth.clavia.test', $parsed['issuer']['CN']);
        self::assertSame('RSA-SHA256', $parsed['signatureTypeSN'], 'The RS256 primitive.');
        self::assertSame('Digital Signature', $parsed['extensions']['keyUsage']);
        self::assertSame(gmmktime(9, 0, 0, 3, 4, 2026), $parsed['validFrom_time_t']);
        self::assertSame(gmmktime(9, 0, 0, 3, 4, 2036), $parsed['validTo_time_t'], 'Ten years.');
        self::assertSame(gmmktime(9, 0, 0, 3, 4, 2036), $certificate->validUntil->getTimestamp());
        self::assertSame('000000', $certificate->validUntil->format('u'), 'Kept as the certificate says it.');
        self::assertLessThan(0x80, hexdec(substr($parsed['serialNumberHex'], 0, 2)), 'A positive serial.');
    }

    public function testACertificateBuiltIsKept(): void
    {
        $key = $this->keys->create(SigningAlgorithm::RS256, $this->clock->now());

        $certificate = $this->certificates()->of($key->publicJwk);

        self::assertSame($certificate, $this->store->get($key->kid()));
    }

    public function testASignerThatRefusesLeavesTheKeyWithoutACertificateUntilItSigns(): void
    {
        $key = $this->keys->create(SigningAlgorithm::RS256, $this->clock->now());
        $refusing = new class ($this->keys) implements TokenSigner {
            public bool $refuses = true;

            public function __construct(private readonly TokenSigner $signer)
            {
            }

            #[\Override]
            public function activeKey(): SigningKeyReference
            {
                return $this->signer->activeKey();
            }

            #[\Override]
            public function nextKey(): ?SigningKeyReference
            {
                return $this->signer->nextKey();
            }

            #[\Override]
            public function sign(SigningKeyReference $key, string $signingInput): string
            {
                return $this->signer->sign($key, $signingInput);
            }

            #[\Override]
            public function signCertificate(SigningKeyReference $key, string $tbsCertificate): string
            {
                return $this->refuses
                    ? throw new SigningFailed('The provider is unreachable.')
                    : $this->signer->signCertificate($key, $tbsCertificate);
            }

            #[\Override]
            public function publicKeys(): array
            {
                return $this->signer->publicKeys();
            }
        };
        $certificates = $this->certificatesSignedBy($refusing);

        self::assertNull($certificates->of($key->publicJwk));
        self::assertTrue($this->logger->hasRecordContaining('The provider is unreachable.'));
        self::assertNull($this->store->get($key->kid()), 'Nothing is kept: the next request tries again.');

        $refusing->refuses = false;
        self::assertNotNull($certificates->of($key->publicJwk));
    }

    private function certificatesSignedBy(TokenSigner $signer): SelfSignedSigningKeyCertificates
    {
        return new SelfSignedSigningKeyCertificates(
            $signer,
            $this->store,
            $this->clock,
            new SeededRandomSource(),
            FixedHosts::system(),
            $this->logger,
        );
    }
}
