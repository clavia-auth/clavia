<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\Remote;

use Clavia\Application\Port\SigningFailed;
use Clavia\Application\Port\SigningKeyReference;
use Clavia\Application\Port\TokenSigner;
use Clavia\Domain\Oidc\PublicJwk;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\Algorithm\SignatureAlgorithm;

/**
 * The {@see TokenSigner} of every remote backend: one key that signs, and the retired keys
 * still published.
 *
 * - **The `kid` is the RFC 7638 thumbprint of the public key** the provider reports, like
 *   the `postgres` backend's: it says nothing about the account, project or vault the key
 *   lives in, and it is the same on every server reading the same key.
 * - **Retired keys** (`CLAVIA_SIGNING_RETIRED_KEY_REFS`) are published and never sign.
 *   No provider rotates an asymmetric key in place, so a rotation is a new key, with the
 *   old one kept here until every token it signed has expired.
 * - **The next key** (`CLAVIA_SIGNING_NEXT_KEY_REF`) is published after the active key and
 *   signs no token, only its own certificate ({@see signCertificate()}): relying parties that
 *   pin keys add it before the operator promotes it (docs/design/signing-key-rotation.md).
 * - **Every signature is verified before it leaves**, against the published key. A
 *   provider that signed the wrong bytes — a digest taken for a message, a mismatched
 *   algorithm — would otherwise issue tokens that fail at every relying party and nowhere
 *   here; checking costs a fraction of the round trip that produced the signature.
 */
final class RemoteTokenSigner implements TokenSigner
{
    /** @var array<string, PublicJwk> Public halves read in this process, by reference. */
    private array $known = [];

    /**
     * @param list<RemoteSigningKey> $retired Oldest last.
     * @param RemoteSigningKey|null  $next    The key the operator promotes next, if one is named.
     */
    public function __construct(
        private readonly RemoteSigningKey $active,
        private readonly array $retired,
        private readonly SigningAlgorithm $algorithm,
        private readonly PublicKeyCache $cache,
        private readonly ?RemoteSigningKey $next = null,
    ) {
    }

    #[\Override]
    public function activeKey(): SigningKeyReference
    {
        return new SigningKeyReference($this->publicKeyOf($this->active)->kid, $this->algorithm);
    }

    #[\Override]
    public function nextKey(): ?SigningKeyReference
    {
        return $this->next === null
            ? null
            : new SigningKeyReference($this->publicKeyOf($this->next)->kid, $this->algorithm);
    }

    #[\Override]
    public function sign(SigningKeyReference $key, string $signingInput): string
    {
        return $this->signWith($this->active, $key, $signingInput);
    }

    #[\Override]
    public function signCertificate(SigningKeyReference $key, string $tbsCertificate): string
    {
        if ($tbsCertificate === '' || $tbsCertificate[0] !== "\x30") {
            throw new SigningFailed('Only a DER SEQUENCE, a TBSCertificate, is signed this way.');
        }

        $next = $this->next;
        if ($next !== null && $key->kid === $this->publicKeyOf($next)->kid) {
            return $this->signWith($next, $key, $tbsCertificate);
        }

        return $this->signWith($this->active, $key, $tbsCertificate);
    }

    /**
     * Sign `$input` with `$signer`, which `$key` must name, and verify the signature against its published key.
     *
     * @return non-empty-string
     */
    private function signWith(RemoteSigningKey $signer, SigningKeyReference $key, string $input): string
    {
        $published = $this->publicKeyOf($signer);
        if ($key->kid !== $published->kid || $key->algorithm !== $this->algorithm) {
            throw new SigningFailed(sprintf('Signing key %s is not the active key.', $key->kid));
        }

        $digest = hash($this->algorithm->hashAlgorithm(), $input, true);
        $signature = $signer->sign($digest, $this->algorithm);

        if (! self::verifier($this->algorithm)->verify(new JWK($published->toArray()), $input, $signature)) {
            throw new SigningFailed(
                'The signature the signing service returned does not verify against its public key: the key, '
                . 'its algorithm or the service is not what this server expects.',
            );
        }

        return $signature;
    }

    #[\Override]
    public function publicKeys(): array
    {
        $next = $this->next === null ? [] : [$this->next];

        return array_map($this->publicKeyOf(...), [$this->active, ...$next, ...$this->retired]);
    }

    /**
     * The active key's public half, as the provider reports it.
     *
     * @throws SigningFailed When the provider cannot be read, or the key does not sign with this algorithm.
     */
    public function publicKeyOfTheActive(): PublicJwk
    {
        return $this->publicKeyOf($this->active);
    }

    private function publicKeyOf(RemoteSigningKey $key): PublicJwk
    {
        $reference = $key->reference();
        if (isset($this->known[$reference])) {
            return $this->known[$reference];
        }

        $publicKey = $this->cache->get($reference, $this->algorithm);
        if ($publicKey === null) {
            $publicKey = $key->publicKey($this->algorithm);
            $this->cache->put($reference, $publicKey);
        }

        return $this->known[$reference] = $publicKey;
    }

    private static function verifier(SigningAlgorithm $algorithm): SignatureAlgorithm
    {
        return match ($algorithm) {
            SigningAlgorithm::RS256 => new RS256(),
        };
    }
}
