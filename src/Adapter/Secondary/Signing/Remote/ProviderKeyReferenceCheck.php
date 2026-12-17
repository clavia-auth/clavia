<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\Remote;

use Clavia\Application\Port\CheckedKey;
use Clavia\Application\Port\DecryptionFailed;
use Clavia\Application\Port\KeyReferenceCheck;
use Clavia\Application\Port\SigningFailed;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\RandomSource;
use Clavia\Domain\Tenancy\KeyUsage;

/**
 * A reference checked at the provider before it is saved (docs/design/multi-tenancy-organisations.md §2, *What is
 * checked*), through the classes that will use it: its form, as at boot; its public half read, which the remote
 * signer holds to RS256 and the remote encryption keys to an RSA key of 2048 bits or more; and for a key that signs,
 * one signature over random bytes made and verified against that half. The key is then known by that half's RFC 7638
 * thumbprint. Nothing is kept but the public half, cached by reference as every key's is.
 */
final readonly class ProviderKeyReferenceCheck implements KeyReferenceCheck
{
    public function __construct(private TenantProviderKeys $keys, private RandomSource $random)
    {
    }

    /** The smallest RSA modulus a key of a provider is taken with, as everywhere this server reads one. */
    private const int MIN_BITS = 2048;

    #[\Override]
    public function check(KeyUsage $usage, string $reference): CheckedKey
    {
        try {
            $key = $this->keys->alone($usage, $reference);
            $public = $key->publicKeyOfTheActive();
            if ($key instanceof RemoteTokenSigner) {
                $_ = $key->sign($key->activeKey(), $this->random->bytes(32));
            }
        } catch (InvalidKeyReference | InvalidValue) {
            // A provider's own words may repeat the reference: these never do.
            return CheckedKey::refused(
                'The reference is not one this server\'s provider takes: a key version in its own form, never an '
                . 'alias, of a provider that keeps keys of this kind.',
            );
        } catch (SigningFailed | DecryptionFailed) {
            return CheckedKey::refused($usage->signs()
                ? 'The provider made no signature with that key that verifies against its public half.'
                : 'The provider gave no RSA public key of 2048 bits or more for that key.');
        }
        $bits = $public->bits();
        if ($bits < self::MIN_BITS) {
            return CheckedKey::refused(
                sprintf('The key is an RSA key of %d bits: %d at least are taken.', $bits, self::MIN_BITS),
            );
        }
        return CheckedKey::works($public->kid);
    }

    #[\Override]
    public function thumbprint(KeyUsage $usage, string $reference): ?string
    {
        try {
            return $this->keys->alone($usage, $reference)->publicKeyOfTheActive()->kid;
        } catch (InvalidKeyReference | InvalidValue | SigningFailed | DecryptionFailed) {
            return null;
        }
    }
}
