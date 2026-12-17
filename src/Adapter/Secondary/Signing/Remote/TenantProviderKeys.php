<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\Remote;

use Clavia\Adapter\Secondary\Saml\Remote\CertificateCache;
use Clavia\Adapter\Secondary\Saml\Remote\RemoteServiceProviderKeys;
use Clavia\Application\Port\EncryptionKeys;
use Clavia\Application\Port\Saml\ServiceProviderKeys;
use Clavia\Application\Port\TokenSigner;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\RandomSource;
use Clavia\Domain\Tenancy\KeyReferences;
use Clavia\Domain\Tenancy\KeyUsage;
use Clavia\Domain\Tenancy\TenantKeyReferenceRepository;
use Clavia\Domain\Tenancy\TenantKeyReferences;

/**
 * The keys the tenant in scope keeps at the instance's providers (docs/design/multi-tenancy-organisations.md §2,
 * *Keys for tenants other than the system one*), built from its rows of `tenant_key_references` as the system
 * tenant's are built from its settings: the same {@see RemoteTokenSigner}, {@see RemoteEncryptionKeys} and
 * {@see RemoteServiceProviderKeys}, the same caches of public halves and certificates (a reference names one key
 * version across the instance). Null for a usage the tenant keeps in its own rows.
 *
 * Read at each call, never kept: a worker takes several tenants in turn, and an operator moves references.
 */
final readonly class TenantProviderKeys
{
    public function __construct(
        private TenantScope $scope,
        private TenantKeyReferenceRepository $references,
        private ?RemoteKeyFactory $signingBackend,
        private ?RemoteKeyFactory $samlBackend,
        private SigningAlgorithm $algorithm,
        private PublicKeyCache $publicKeys,
        private CertificateCache $certificates,
        private Clock $clock,
        private RandomSource $random,
        private CurrentHosts $hosts,
    ) {
    }

    /**
     * @throws InvalidKeyReference When a saved reference is no longer in the provider's form.
     */
    public function signer(): ?TokenSigner
    {
        $references = $this->ofTheTenant()->for(KeyUsage::Signing);
        $backend = $this->signingBackend;
        if ($references === null || $backend === null) {
            return null;
        }

        return new RemoteTokenSigner(
            $backend->signingKey($references->active),
            array_map($backend->signingKey(...), $references->retired),
            $this->algorithm,
            $this->publicKeys,
            $references->next === null ? null : $backend->signingKey($references->next),
        );
    }

    /**
     * @throws InvalidKeyReference
     */
    public function encryptionKeys(): ?EncryptionKeys
    {
        $references = $this->ofTheTenant()->for(KeyUsage::Encryption);
        $backend = $this->signingBackend;
        if ($references === null || $backend === null) {
            return null;
        }

        return new RemoteEncryptionKeys(
            $backend->decryptionKey($references->active),
            $references->next === null ? null : $backend->decryptionKey($references->next),
            array_map($backend->decryptionKey(...), $references->retired),
            $this->publicKeys,
        );
    }

    /**
     * @throws InvalidKeyReference
     */
    public function serviceProviderKeys(): ?ServiceProviderKeys
    {
        $keys = $this->ofTheTenant();
        $signing = $keys->for(KeyUsage::SamlSigning);
        $encryption = $keys->for(KeyUsage::SamlEncryption);
        $backend = $this->samlBackend;
        if ($signing === null || $encryption === null || $backend === null) {
            return null;
        }

        return new RemoteServiceProviderKeys(
            $backend->signingKey($signing->active),
            $backend->decryptionKey($encryption->active),
            $signing->next === null ? null : $backend->signingKey($signing->next),
            $encryption->next === null ? null : $backend->decryptionKey($encryption->next),
            array_map($backend->decryptionKey(...), $encryption->retired),
            $this->certificates,
            $this->clock,
            $this->random,
            $this->hosts,
        );
    }

    /**
     * One key, alone, as a usage would use it: what {@see ProviderKeyReferenceCheck} exercises before a reference is
     * saved.
     *
     * @throws InvalidKeyReference
     */
    public function alone(KeyUsage $usage, string $reference): RemoteTokenSigner|RemoteEncryptionKeys
    {
        $backend = ($usage->isSaml() ? $this->samlBackend : $this->signingBackend)
            ?? throw new InvalidKeyReference('No provider keeps keys of this usage on this server.');
        $references = KeyReferences::of($usage, $reference, null, []);

        return $usage->signs()
            ? new RemoteTokenSigner($backend->signingKey($references->active), [], $this->algorithm, $this->publicKeys)
            : new RemoteEncryptionKeys($backend->decryptionKey($references->active), null, [], $this->publicKeys);
    }

    private function ofTheTenant(): TenantKeyReferences
    {
        $tenant = $this->scope->current();

        return $tenant->isSystem() ? TenantKeyReferences::none() : $this->references->of($tenant->id);
    }
}
