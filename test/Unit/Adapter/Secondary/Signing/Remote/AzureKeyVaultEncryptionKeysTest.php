<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Secondary\Signing\Remote;

use Clavia\Adapter\Secondary\Signing\Remote\AzureKeyVaultDecryptionKey;
use Clavia\Adapter\Secondary\Signing\Remote\JsonApi;
use Clavia\Adapter\Secondary\Signing\Remote\RemoteDecryptionKey;
use ClaviaTest\Support\Contract\RemoteEncryptionKeysContract;
use ClaviaTest\Support\Fake\FakeHttpClient;
use ClaviaTest\Support\Fake\FakeKeyVault;
use ClaviaTest\Support\Fake\LocalHsm;
use ClaviaTest\Support\Fake\StaticAccessTokens;
use Fig\Http\Message\StatusCodeInterface;
use Laminas\Diactoros\RequestFactory;
use Laminas\Diactoros\Response\JsonResponse;
use Laminas\Diactoros\StreamFactory;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/** Encryption keys in Azure Key Vault, over its mocked transport: RSA keys allowed to decrypt, `RSA-OAEP-256`. */
final class AzureKeyVaultEncryptionKeysTest extends TestCase
{
    use RemoteEncryptionKeysContract;

    /** @var array<int, FakeKeyVault> */
    private array $vault = [];

    private int $calls = 0;

    #[\Override]
    protected function decryptionKey(int $index): RemoteDecryptionKey
    {
        if (! isset($this->vault[$index])) {
            $this->vault[$index] = new FakeKeyVault(self::url($index), new LocalHsm($index));
            $this->vault[$index]->operations = ['encrypt', 'decrypt'];
        }

        return new AzureKeyVaultDecryptionKey($this->api(), new StaticAccessTokens('azure-token'), self::url($index));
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
            $url = (string) $request->getUri()->withQuery('');
            foreach ($this->vault as $vault) {
                if ($url === $vault->keyUrl || str_starts_with($url, $vault->keyUrl . '/')) {
                    return $vault($request);
                }
            }

            return new JsonResponse(['error' => ['code' => 'KeyNotFound']], StatusCodeInterface::STATUS_NOT_FOUND);
        };

        return new JsonApi(new FakeHttpClient($route), new RequestFactory(), new StreamFactory(), 'Azure Key Vault');
    }

    private static function url(int $index): string
    {
        return 'https://clavia-prod.vault.azure.net/keys/request-' . $index . '/' . str_repeat((string) $index, 32);
    }
}
