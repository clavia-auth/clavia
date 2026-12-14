<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Adapter\Primary\Cli\GenerateEncryptionKeysCommand;
use Clavia\Adapter\Primary\Cli\ListEncryptionKeysCommand;
use Clavia\Adapter\Primary\Cli\RotateEncryptionKeyCommand;
use Clavia\Domain\Audit\AuditEventType;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\TestStorage;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

/**
 * The keys clients encrypt request objects to (#395, docs/design/encrypted-request-objects.md §4, §6): made, rotated
 * and listed from the shell and the Management API, published in the JWKS after the signing keys with `use: enc`, and
 * never any private material in an answer.
 */
final class EncryptionKeysTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

    public function testTheJwksPublishesNoEncryptionKeyUntilOneIsMade(): void
    {
        self::assertSame([], $this->encryptionKeys());
    }

    public function testGeneratingPublishesTheActiveAndNextKeysAfterTheSigningKeys(): void
    {
        $tester = $this->command(GenerateEncryptionKeysCommand::class);

        self::assertSame(Command::SUCCESS, $tester->execute([]));
        self::assertStringContainsString('Created encryption key', $tester->getDisplay());
        $keys = $this->jwks();
        self::assertSame('sig', $keys[0]['use'] ?? 'sig', 'The signing key first.');
        $encryption = $this->encryptionKeys();
        self::assertCount(2, $encryption);
        foreach ($encryption as $key) {
            self::assertSame(['kty', 'use', 'alg', 'kid', 'n', 'e'], array_keys($key));
            self::assertSame('RSA-OAEP-256', $key['alg']);
        }
        self::assertSame(2, $this->audited(AuditEventType::EncryptionKeyCreated));

        self::assertSame(Command::FAILURE, $tester->execute([]), 'A second generation is a rotation.');
        self::assertStringContainsString('encryption-keys:rotate', $tester->getDisplay());
        self::assertSame(Command::FAILURE, $tester->execute(['--next' => true]), 'There is a next key.');
    }

    public function testTheKeysAreListedRotatedAndPreparedThroughTheManagementApi(): void
    {
        $this->command(GenerateEncryptionKeysCommand::class)->execute([]);
        $this->adminToken();
        $published = $this->encryptionKeys();
        self::assertCount(2, $published);
        $active = $published[0]['kid'] ?? null;
        $next = $published[1]['kid'] ?? null;
        self::assertIsString($active);
        self::assertIsString($next);

        $listed = $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/encryption-keys');
        self::assertSame(StatusCodeInterface::STATUS_OK, $listed->getStatusCode(), (string) $listed->getBody());
        $keys = self::document($listed);
        self::assertSame(
            [$next, $active],
            array_map(static fn (mixed $key): mixed => is_array($key) ? $key['kid'] : null, $keys),
        );
        self::assertStringNotContainsString('PRIVATE', (string) $listed->getBody());

        $rotated = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/encryption-keys/rotate');

        self::assertSame(StatusCodeInterface::STATUS_OK, $rotated->getStatusCode(), (string) $rotated->getBody());
        $rotation = self::document($rotated);
        self::assertIsArray($rotation['active']);
        self::assertIsArray($rotation['retired']);
        self::assertIsArray($rotation['next']);
        self::assertSame($next, $rotation['active']['kid']);
        self::assertSame($active, $rotation['retired']['kid']);
        self::assertFalse($rotation['retired']['published']);
        self::assertIsString($rotation['retired']['decrypts_until']);
        $published = array_map(static fn (array $key): mixed => $key['kid'], $this->encryptionKeys());
        self::assertSame([$next, $rotation['next']['kid']], $published, 'The retired key left the JWKS.');
        self::assertSame(1, $this->audited(AuditEventType::EncryptionKeyRotated));

        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/encryption-keys/next')->getStatusCode(),
        );
    }

    public function testTheirEventsAreReadThroughTheAuditTrail(): void
    {
        // Read back through the Management API, every answer checked against its document (#418).
        $this->command(GenerateEncryptionKeysCommand::class)->execute([]);
        $this->adminToken();
        $rotated = self::document($this->api(RequestMethodInterface::METHOD_POST, '/api/v1/encryption-keys/rotate'));
        self::assertIsArray($rotated['active']);
        $promoted = $rotated['active']['kid'];
        self::assertIsString($promoted);

        $events = $this->api(
            RequestMethodInterface::METHOD_GET,
            '/api/v1/audit-events?target_type=encryption_key&target_id=' . rawurlencode($promoted),
        );

        self::assertSame(StatusCodeInterface::STATUS_OK, $events->getStatusCode(), (string) $events->getBody());
        $items = self::document($events)['items'] ?? null;
        self::assertIsArray($items);
        self::assertSame(
            ['encryption_key.rotated', 'encryption_key.created'],
            array_map(static fn (mixed $event): mixed => is_array($event) ? $event['type'] : null, $items),
            'Made as the next key, then promoted; newest first.',
        );
    }

    public function testANextKeyIsPreparedOnAServerWithoutOne(): void
    {
        $this->adminToken();

        $prepared = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/encryption-keys/next');

        self::assertSame(
            StatusCodeInterface::STATUS_CREATED,
            $prepared->getStatusCode(),
            (string) $prepared->getBody(),
        );
        $key = self::document($prepared);
        self::assertSame('next', $key['status']);
        self::assertSame(
            [$key['kid']],
            array_map(static fn (array $jwk): mixed => $jwk['kid'], $this->encryptionKeys()),
        );
    }

    public function testTheShellRotatesAndListsTheKeys(): void
    {
        $rotate = $this->command(RotateEncryptionKeyCommand::class);
        self::assertSame(Command::SUCCESS, $rotate->execute([]));
        self::assertStringContainsString('There was no active key to retire.', $rotate->getDisplay());
        self::assertSame(Command::SUCCESS, $rotate->execute([]));
        self::assertStringContainsString('still decrypts until', $rotate->getDisplay());

        $list = $this->command(ListEncryptionKeysCommand::class);
        self::assertSame(Command::SUCCESS, $list->execute([]));
        self::assertMatchesRegularExpression('/retired\s*\|[^|]+\|\s*no\s*\|\s*until /', $list->getDisplay());
    }

    public function testReadingNeedsReadSigningKeysAndChangingNeedsCreateSigningKeys(): void
    {
        $this->adminToken(['read:signing_keys']);

        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/encryption-keys')->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_FORBIDDEN,
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/encryption-keys/rotate')->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_FORBIDDEN,
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/encryption-keys/next')->getStatusCode(),
        );
    }

    public function testARemoteBackendPublishesNoEncryptionKeyAndManagesNoneHere(): void
    {
        $this->boot([
            'CLAVIA_SIGNING_BACKEND' => 'aws-kms',
            'CLAVIA_SIGNING_KEY_REF' => 'arn:aws:kms:eu-west-1:123456789012:key/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0',
        ]);
        $this->adminToken();

        foreach (
            [
                [RequestMethodInterface::METHOD_GET, '/api/v1/encryption-keys'],
                [RequestMethodInterface::METHOD_POST, '/api/v1/encryption-keys/rotate'],
                [RequestMethodInterface::METHOD_POST, '/api/v1/encryption-keys/next'],
            ] as [$method, $path]
        ) {
            self::assertSame(StatusCodeInterface::STATUS_CONFLICT, $this->api($method, $path)->getStatusCode(), $path);
        }
    }

    /** @param class-string<Command> $command */
    private function command(string $command): CommandTester
    {
        $instance = $this->container()->get($command);
        self::assertInstanceOf(Command::class, $instance);

        return new CommandTester($instance);
    }

    /** @return list<array<array-key, mixed>> */
    private function jwks(): array
    {
        $keys = self::json($this->get('/oidc/jwks.json'))['keys'];
        self::assertIsArray($keys);

        return array_values(array_map(static function (mixed $key): array {
            self::assertIsArray($key);

            return $key;
        }, $keys));
    }

    /** @return list<array<array-key, mixed>> */
    private function encryptionKeys(): array
    {
        return array_values(array_filter(
            $this->jwks(),
            static fn (array $key): bool => ($key['use'] ?? null) === 'enc',
        ));
    }

    private function audited(AuditEventType $type): int
    {
        return (int) TestStorage::database()->fetchValue(
            'SELECT count(*) FROM audit_events WHERE type = :type',
            ['type' => $type->value],
        );
    }
}
