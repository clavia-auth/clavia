<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Oidc;

use Clavia\Application\Oidc\Keys\PublishedSigningKey;
use Clavia\Application\Oidc\Keys\PublishEncryptionKeys;
use Clavia\Application\Oidc\Keys\PublishSigningKeys;
use Clavia\Application\Port\DecryptionFailed;
use Fig\Http\Message\StatusCodeInterface;
use Laminas\Diactoros\Response\JsonResponse;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;

/**
 * The JWK Set relying parties verify this server's tokens with (RFC 7517 §5), at the
 * `jwks_uri`.
 *
 * Cacheable for {@see PublishSigningKeys::CACHE_MAX_AGE}, the number key rotation is
 * designed around. Rendered from stored public keys only.
 *
 * A key with a certificate carries it as `x5c` (RFC 7517 §4.7: a one-element chain, the certificate
 * holding this very key) and its SHA-256 thumbprint as `x5t#S256` (§4.9), for relying parties that
 * verify with a certificate. A key without one is published as it was. After them, the keys clients encrypt request
 * objects to (`use: enc`, RSA-OAEP-256; docs/design/encrypted-request-objects.md), never with a certificate.
 */
final readonly class JwksHandler implements RequestHandlerInterface
{
    public function __construct(
        private PublishSigningKeys $publish,
        private PublishEncryptionKeys $encryption,
        private LoggerInterface $logger,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $keys = array_map(static function (PublishedSigningKey $key): array {
            $certificate = $key->certificate;

            return $certificate === null ? $key->jwk->toArray() : [
                ...$key->jwk->toArray(),
                'x5c' => [$certificate->base64()],
                'x5t#S256' => $certificate->thumbprintS256(),
            ];
        }, ($this->publish)());
        // After the signing keys, the keys clients encrypt request objects to (`use: enc`, RFC 7517 §4.2).
        try {
            foreach (($this->encryption)() as $key) {
                $keys[] = $key->toArray();
            }
        } catch (DecryptionFailed $unavailable) {
            // A KMS that cannot be read takes the encryption keys out, never the signing keys: clients then encrypt
            // nothing, and tokens still verify.
            $this->logger->warning('The JWKS is served without its encryption keys: {reason}', [
                'reason' => $unavailable->getMessage(),
            ]);
        }

        return new JsonResponse(
            ['keys' => $keys],
            StatusCodeInterface::STATUS_OK,
            ['Cache-Control' => sprintf('public, max-age=%d', PublishSigningKeys::CACHE_MAX_AGE)],
        );
    }
}
