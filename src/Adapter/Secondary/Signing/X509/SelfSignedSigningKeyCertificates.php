<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\X509;

use Clavia\Application\Port\NoActiveSigningKey;
use Clavia\Application\Port\SigningFailed;
use Clavia\Application\Port\SigningKeyCertificates;
use Clavia\Application\Port\SigningKeyReference;
use Clavia\Application\Port\TokenSigner;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\Oidc\PublicJwk;
use Clavia\Domain\Oidc\SigningKeyCertificate;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\RandomSource;
use DateTimeImmutable;
use Psr\Log\LoggerInterface;

/**
 * Token signing keys' certificates, for every backend: built through the {@see TokenSigner}, so a key
 * held at a provider is certified as one held here, and no private key is read for it.
 *
 * - **Signed by the key it certifies** (self-signed), `sha256WithRSAEncryption`, which is the RS256
 *   primitive (RSASSA-PKCS1-v1_5 over SHA-256), through {@see TokenSigner::signCertificate()}, which signs
 *   a DER `SEQUENCE` and nothing else: it begins with `0x30`, which no JWS signing input (base64url, then
 *   a dot) can, so neither signature can pass for the other.
 * - **The active and the next key** are certified, the next one before it signs, so a relying party
 *   that pins certificates can add it ahead of a rotation. A key retired before anything asked for its
 *   certificate never gets one.
 * - **Built once, kept for good** ({@see SigningKeyCertificateStore}): the bytes a relying party pinned
 *   never change, and serving the JWKS calls no provider.
 * - `CN=<issuer host>`, ten years of validity from when it is built (those who use it pin the key and
 *   rarely read the dates), a random positive serial, `keyUsage` `digitalSignature`.
 */
final readonly class SelfSignedSigningKeyCertificates implements SigningKeyCertificates
{
    private const int VALIDITY_YEARS = 10;

    /**
     * @param CurrentHosts $tenant Whose certificates these are: their common name is its issuer's host.
     */
    public function __construct(
        private TokenSigner $signer,
        private SigningKeyCertificateStore $store,
        private Clock $clock,
        private RandomSource $random,
        private CurrentHosts $tenant,
        private LoggerInterface $logger,
    ) {
    }

    #[\Override]
    public function of(PublicJwk $key): ?SigningKeyCertificate
    {
        $kept = $this->store->get($key->kid);
        if ($kept !== null) {
            return $kept;
        }

        try {
            $reference = $this->signingReference($key);
            if ($reference === null) {
                return null;
            }
            $certificate = $this->build($key, $reference);
        } catch (SigningFailed $failed) {
            // A rotation in the meantime, or the provider refusing: the key is published without its
            // certificate for now, and the next request tries again.
            $this->logger->warning('The certificate of signing key {kid} could not be signed: {reason}', [
                'kid' => $key->kid,
                'reason' => $failed->getMessage(),
            ]);

            return null;
        }

        return $this->store->putIfAbsent($key->kid, $certificate);
    }

    /**
     * The reference that signs `$key`'s certificate: the active key's or the next key's, when `$key` is
     * one of them; null for any other key, which can no longer sign.
     *
     * @throws SigningFailed When the signer cannot say which keys those are now.
     */
    private function signingReference(PublicJwk $key): ?SigningKeyReference
    {
        try {
            $candidates = [$this->signer->activeKey(), $this->signer->nextKey()];
        } catch (NoActiveSigningKey) {
            $candidates = [$this->signer->nextKey()];
        }
        foreach ($candidates as $candidate) {
            if ($candidate !== null && $candidate->kid === $key->kid && $candidate->algorithm === $key->algorithm) {
                return $candidate;
            }
        }

        return null;
    }

    /** @throws SigningFailed */
    private function build(PublicJwk $key, SigningKeyReference $reference): SigningKeyCertificate
    {
        // Whole seconds: the certificate's times have no fraction, and its notAfter is kept beside it.
        $now = new DateTimeImmutable('@' . $this->clock->now()->getTimestamp());
        $until = $now->modify(sprintf('+%d years', self::VALIDITY_YEARS));
        $publicKey = RsaPublicKey::fromJwk($key);
        $subject = $this->tenant->hosts()->issuerHost;

        return SigningKeyCertificate::of(
            SelfSignedCertificate::build(
                $subject,
                $subject,
                $publicKey,
                $publicKey,
                KeyUsage::Signing,
                $this->serial(),
                $now,
                $until,
                fn (string $tbs): string => $this->signer->signCertificate($reference, $tbs),
            ),
            $until,
        );
    }

    /** 16 random bytes, positive and never zero (RFC 5280 §4.1.2.2). */
    private function serial(): string
    {
        $bytes = $this->random->bytes(16);

        return chr((ord($bytes[0]) & 0x7F) | 0x01) . substr($bytes, 1);
    }
}
