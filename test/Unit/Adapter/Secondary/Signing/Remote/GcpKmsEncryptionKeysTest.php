<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Secondary\Signing\Remote;

use Clavia\Adapter\Secondary\Signing\Remote\Gcp\GcpKmsKey;
use Clavia\Adapter\Secondary\Signing\Remote\GcpKmsDecryptionKey;
use Clavia\Adapter\Secondary\Signing\Remote\JsonApi;
use Clavia\Adapter\Secondary\Signing\Remote\RemoteDecryptionKey;
use ClaviaTest\Support\Contract\RemoteEncryptionKeysContract;
use ClaviaTest\Support\Fake\FakeCloudKms;
use ClaviaTest\Support\Fake\FakeHttpClient;
use ClaviaTest\Support\Fake\LocalHsm;
use ClaviaTest\Support\Fake\StaticAccessTokens;
use Fig\Http\Message\StatusCodeInterface;
use Laminas\Diactoros\RequestFactory;
use Laminas\Diactoros\Response\JsonResponse;
use Laminas\Diactoros\StreamFactory;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/** Encryption keys in Google Cloud KMS, over its mocked transport: `RSA_DECRYPT_OAEP_*_SHA256` key versions. */
final class GcpKmsEncryptionKeysTest extends TestCase
{
    use RemoteEncryptionKeysContract;

    /** @var array<int, FakeCloudKms> */
    private array $kms = [];

    private int $calls = 0;

    #[\Override]
    protected function decryptionKey(int $index): RemoteDecryptionKey
    {
        if (! isset($this->kms[$index])) {
            $this->kms[$index] = new FakeCloudKms(self::version($index), new LocalHsm($index));
            $this->kms[$index]->algorithm = 'RSA_DECRYPT_OAEP_2048_SHA256';
        }

        return new GcpKmsDecryptionKey($this->api(), new StaticAccessTokens('google-token'), self::version($index));
    }

    #[\Override]
    protected function providerCalls(): int
    {
        return $this->calls;
    }

    private function api(): JsonApi
    {
        $route = function (RequestInterface $request): ResponseInterface {
            $this->calls++;
            $path = (string) $request->getUri();
            foreach ($this->kms as $kms) {
                $prefix = GcpKmsKey::API . $kms->keyVersion;
                if (str_starts_with($path, $prefix . ':') || str_starts_with($path, $prefix . '/')) {
                    return $kms($request);
                }
            }

            return new JsonResponse(
                ['error' => ['code' => StatusCodeInterface::STATUS_NOT_FOUND, 'message' => 'Not found.']],
                StatusCodeInterface::STATUS_NOT_FOUND,
            );
        };

        return new JsonApi(new FakeHttpClient($route), new RequestFactory(), new StreamFactory(), 'Google Cloud KMS');
    }

    private static function version(int $index): string
    {
        return 'projects/p/locations/europe-west1/keyRings/clavia/cryptoKeys/request-' . $index
            . '/cryptoKeyVersions/1';
    }
}
