<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Oidc;

use Clavia\Domain\Shared\Base64Url;
use Clavia\Domain\Shared\InvalidValue;
use DateTimeImmutable;

/**
 * A token signing key's self-signed X.509 certificate (RFC 5280), for relying parties that verify
 * with a certificate rather than a bare JWK: the JWKS carries it as `x5c` (RFC 7517 §4.7), and an
 * operator copies it, or one of its fingerprints, into such a relying party's configuration.
 *
 * Only public material: the certificate holds the key's public half, which the JWKS publishes
 * anyway. Its bytes are kept as they were built, never parsed here; `$validUntil` is its `notAfter`,
 * recorded beside it when it was built.
 */
final readonly class SigningKeyCertificate
{
    /**
     * @param non-empty-string $der
     */
    private function __construct(
        private string $der,
        public DateTimeImmutable $validUntil,
    ) {
    }

    /**
     * @param string $der The certificate, DER.
     *
     * @throws InvalidValue When it is empty, or is not a DER `SEQUENCE`.
     */
    public static function of(string $der, DateTimeImmutable $validUntil): self
    {
        if ($der === '' || $der[0] !== "\x30") {
            throw new InvalidValue('A certificate is a DER SEQUENCE.');
        }

        return new self($der, $validUntil);
    }

    /** @return non-empty-string The DER bytes. */
    public function der(): string
    {
        return $this->der;
    }

    /**
     * The DER in standard base64, as `x5c` carries each certificate (RFC 7517 §4.7: base64, not
     * base64url).
     *
     * @return non-empty-string
     */
    public function base64(): string
    {
        return base64_encode($this->der);
    }

    /**
     * `BEGIN CERTIFICATE` PEM (RFC 7468 §5), what a person pastes into a relying party.
     *
     * @return non-empty-string
     */
    public function pem(): string
    {
        return "-----BEGIN CERTIFICATE-----\n" . chunk_split($this->base64(), 64, "\n")
            . "-----END CERTIFICATE-----\n";
    }

    /**
     * SHA-1 of the DER, lower-case hex: the fingerprint older relying parties are configured with,
     * and the value of `x5t` (RFC 7517 §4.8). A name to compare, never a reason to trust.
     *
     * @return non-empty-string
     *
     * @psalm-suppress WeakHash SHA-1 is the fingerprint those relying parties ask for, a name for a certificate
     *                 they are given, never what verifies one.
     */
    public function sha1(): string
    {
        return hash('sha1', $this->der);
    }

    /**
     * SHA-256 of the DER, lower-case hex, as the SAML keys' `certificate_sha256` is written.
     *
     * @return non-empty-string
     */
    public function sha256(): string
    {
        return hash('sha256', $this->der);
    }

    /**
     * The JWK member `x5t#S256` (RFC 7517 §4.9): SHA-256 of the DER, base64url.
     *
     * @return non-empty-string
     */
    public function thumbprintS256(): string
    {
        $thumbprint = Base64Url::encode(hash('sha256', $this->der, true));
        assert($thumbprint !== '');

        return $thumbprint;
    }
}
