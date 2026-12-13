<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Primary\Http\Oidc;

use Clavia\Adapter\Primary\Http\Oidc\JwksHandler;
use Clavia\Application\Oidc\Keys\PublishEncryptionKeys;
use Clavia\Application\Oidc\Keys\PublishSigningKeys;
use Clavia\Application\Port\DecryptionFailed;
use Clavia\Application\Port\EncryptionKeys;
use Clavia\Domain\Oidc\SigningAlgorithm;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemorySigningKeyCertificates;
use ClaviaTest\Support\Fake\InMemorySigningKeys;
use ClaviaTest\Support\RecordingLogger;
use Fig\Http\Message\StatusCodeInterface;
use Laminas\Diactoros\ServerRequest;
use PHPUnit\Framework\TestCase;

/** A KMS that cannot be read takes the encryption keys out of the JWKS, never the signing keys (#396). */
final class JwksHandlerTest extends TestCase
{
    public function testTheSigningKeysAreServedWhenTheEncryptionKeysCannotBeRead(): void
    {
        $clock = new FrozenClock();
        $signing = new InMemorySigningKeys($clock);
        $signing->create(SigningAlgorithm::RS256, $clock->now());
        $unreachable = new class implements EncryptionKeys {
            #[\Override]
            public function publicKeys(): array
            {
                throw new DecryptionFailed('The provider cannot be reached.');
            }

            #[\Override]
            public function decryptKey(string $kid, string $encryptedKey): string
            {
                throw new DecryptionFailed('The provider cannot be reached.');
            }
        };
        $logger = new RecordingLogger();
        $handler = new JwksHandler(
            new PublishSigningKeys($signing, new InMemorySigningKeyCertificates($signing)),
            new PublishEncryptionKeys($unreachable),
            $logger,
        );

        $response = $handler->handle(new ServerRequest());

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode());
        /** @var array{keys: list<array<string, mixed>>} $jwks */
        $jwks = json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR);
        self::assertCount(1, $jwks['keys']);
        self::assertSame('sig', $jwks['keys'][0]['use'] ?? null);
        self::assertTrue($logger->hasRecordContaining('without its encryption keys'));
    }
}
