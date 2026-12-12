<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Domain\Audit\AuditEventType;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\TestStorage;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;

/**
 * Signing keys in the Management API: what `clavia keys:list` and `keys:rotate` do, for the
 * `postgres` backend — and never any key material in an answer.
 */
final class ManagementSigningKeysTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use MachineFixtures;
    use ManagementFixtures;

    public function testTheKeysAreListedWithoutTheirMaterial(): void
    {
        $this->adminToken();

        $response = $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys');

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode(), (string) $response->getBody());
        $keys = self::document($response);
        self::assertCount(1, $keys);
        self::assertIsArray($keys[0]);
        self::assertSame('active', $keys[0]['status']);
        self::assertSame('RS256', $keys[0]['algorithm']);
        self::assertTrue($keys[0]['published']);
        self::assertNull($keys[0]['published_until']);
        self::assertSame($this->publishedKids(), [$keys[0]['kid']]);
        self::assertNoKeyMaterialIn((string) $response->getBody());
    }

    public function testARotationRetiresTheActiveKeyAndKeepsItPublished(): void
    {
        $this->adminToken();
        $before = self::document($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys'));
        self::assertIsArray($before[0]);

        $rotated = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/rotate');

        self::assertSame(StatusCodeInterface::STATUS_OK, $rotated->getStatusCode(), (string) $rotated->getBody());
        $rotation = self::document($rotated);
        self::assertIsArray($rotation['active']);
        self::assertIsArray($rotation['retired']);
        self::assertSame($before[0]['kid'], $rotation['retired']['kid']);
        self::assertSame('retired', $rotation['retired']['status']);
        self::assertIsString($rotation['retired']['published_until']);
        self::assertNotSame($before[0]['kid'], $rotation['active']['kid']);
        self::assertIsArray($rotation['next']);
        self::assertSame('next', $rotation['next']['status']);
        self::assertNull($rotation['next']['activated_at']);
        // All are published: relying parties find the new key and the next one, and the old one's tokens verify.
        self::assertSame(
            [$rotation['active']['kid'], $rotation['next']['kid'], $rotation['retired']['kid']],
            $this->publishedKids(),
        );
        self::assertNoKeyMaterialIn((string) $rotated->getBody());
        self::assertSame(1, (int) TestStorage::database()->fetchValue(
            'SELECT count(*) FROM audit_events WHERE type = :type',
            ['type' => AuditEventType::SigningKeyRotated->value],
        ));
    }

    /** @psalm-suppress WeakHash The SHA-1 fingerprint is checked against the one computed here. */
    public function testEachKeyComesWithTheCertificateTheJwksPublishes(): void
    {
        $this->adminToken();

        $keys = self::document($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys'));

        self::assertIsArray($keys[0]);
        self::assertIsString($keys[0]['certificate']);
        self::assertSame([$keys[0]['certificate']], $this->publishedKeys()[0]['x5c'] ?? null);
        $der = base64_decode($keys[0]['certificate'], true);
        self::assertIsString($der);
        self::assertSame(hash('sha1', $der), $keys[0]['certificate_sha1']);
        self::assertSame(hash('sha256', $der), $keys[0]['certificate_sha256']);
        self::assertIsString($keys[0]['certificate_valid_until']);
        $pem = "-----BEGIN CERTIFICATE-----\n" . chunk_split($keys[0]['certificate'], 64, "\n")
            . "-----END CERTIFICATE-----\n";
        /** @var array{validTo_time_t: int}|false $parsed */
        $parsed = openssl_x509_parse($pem);
        self::assertIsArray($parsed);
        self::assertSame($parsed['validTo_time_t'], strtotime($keys[0]['certificate_valid_until']));
    }

    public function testAKeyRetiredBeforeItWasCertifiedHasNoCertificateAndItsSuccessorHasOne(): void
    {
        // The key installed before the test was never asked for its certificate, as after an upgrade.
        $this->adminToken();

        $rotation = self::document($this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/rotate'));

        self::assertIsArray($rotation['active']);
        self::assertIsArray($rotation['retired']);
        self::assertIsString($rotation['active']['certificate'], 'Certified as soon as it signs.');
        foreach (['certificate', 'certificate_sha1', 'certificate_sha256', 'certificate_valid_until'] as $field) {
            self::assertNull($rotation['retired'][$field], $field);
        }
    }

    public function testANextKeyIsPreparedOnceListedFirstAndPromotedByTheNextRotation(): void
    {
        // The installed key is a server's from before next keys: it has none.
        $this->adminToken();

        $prepared = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/next');

        self::assertSame(
            StatusCodeInterface::STATUS_CREATED,
            $prepared->getStatusCode(),
            (string) $prepared->getBody(),
        );
        $next = self::document($prepared);
        self::assertSame('next', $next['status']);
        self::assertTrue($next['published']);
        self::assertNull($next['activated_at']);
        self::assertIsString($next['certificate'], 'Certified before it signs.');
        self::assertNoKeyMaterialIn((string) $prepared->getBody());
        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/next')->getStatusCode(),
        );
        $keys = self::document($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys'));
        self::assertIsArray($keys[0]);
        self::assertIsArray($keys[1]);
        self::assertSame([$next['kid'], 'active'], [$keys[0]['kid'], $keys[1]['status']], 'Next, then active.');

        $rotation = self::document($this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/rotate'));

        self::assertIsArray($rotation['active']);
        self::assertSame($next['kid'], $rotation['active']['kid']);
        self::assertSame($next['certificate'], $rotation['active']['certificate']);
        self::assertIsString($rotation['active']['activated_at']);
        self::assertSame(1, (int) TestStorage::database()->fetchValue(
            "SELECT count(*) FROM audit_events WHERE type = :type AND details->>'status' = 'next'",
            ['type' => AuditEventType::SigningKeyCreated->value],
        ));
    }

    public function testRotateAndRevokeTakesBothKeysOutOfTheJwksAtOnce(): void
    {
        $this->adminToken();
        $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/next');
        $before = self::document($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys'));
        self::assertIsArray($before[0]);
        self::assertIsArray($before[1]);
        $next = $before[0]['kid'];
        $active = $before[1]['kid'];
        self::assertIsString($next);
        self::assertIsString($active);

        $rotated = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/rotate', ['revoke' => true]);

        self::assertSame(StatusCodeInterface::STATUS_OK, $rotated->getStatusCode(), (string) $rotated->getBody());
        $rotation = self::document($rotated);
        self::assertIsArray($rotation['active']);
        self::assertIsArray($rotation['next']);
        self::assertIsArray($rotation['revoked']);
        self::assertNull($rotation['retired']);
        self::assertNotContains($rotation['active']['kid'], [$next, $active], 'A fresh key, never the next one.');
        $revoked = array_map(static function (mixed $key): array {
            self::assertIsArray($key);

            return [$key['kid'], $key['status'], $key['published'], is_string($key['revoked_at'])];
        }, $rotation['revoked']);
        self::assertSame([[$active, 'revoked', false, true], [$next, 'revoked', false, true]], $revoked);
        self::assertSame([$rotation['active']['kid'], $rotation['next']['kid']], $this->publishedKids());
        self::assertNoKeyMaterialIn((string) $rotated->getBody());
        self::assertSame(2, (int) TestStorage::database()->fetchValue(
            'SELECT count(*) FROM audit_events WHERE type = :type',
            ['type' => AuditEventType::SigningKeyRevoked->value],
        ));
        $listed = self::document($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys'));
        self::assertSame(
            ['next', 'active', 'revoked', 'revoked'],
            array_map(static fn (mixed $key): mixed => is_array($key) ? $key['status'] : null, $listed),
        );
    }

    public function testARetiredKeyIsRevokedAloneAndTheKeysInUseAreRefused(): void
    {
        $this->adminToken();
        $rotation = self::document($this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/rotate'));
        self::assertIsArray($rotation['retired']);
        self::assertIsArray($rotation['active']);
        self::assertIsArray($rotation['next']);
        $retired = $rotation['retired']['kid'];
        self::assertIsString($retired);

        $revoked = $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/' . $retired . '/revoke');

        self::assertSame(StatusCodeInterface::STATUS_OK, $revoked->getStatusCode(), (string) $revoked->getBody());
        $key = self::document($revoked);
        self::assertSame(['revoked', false], [$key['status'], $key['published']]);
        self::assertIsString($key['retired_at'], 'What it was, kept.');
        self::assertNotContains($retired, $this->publishedKids());
        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/' . $retired . '/revoke')
                ->getStatusCode(),
            'Revoking a revoked key changes nothing.',
        );
        foreach ([$rotation['active']['kid'], $rotation['next']['kid']] as $inUse) {
            self::assertIsString($inUse);
            self::assertSame(
                StatusCodeInterface::STATUS_CONFLICT,
                $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/' . $inUse . '/revoke')
                    ->getStatusCode(),
            );
        }
        self::assertSame(
            StatusCodeInterface::STATUS_NOT_FOUND,
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/no-such-key/revoke')->getStatusCode(),
        );
        self::assertSame(1, (int) TestStorage::database()->fetchValue(
            'SELECT count(*) FROM audit_events WHERE type = :type',
            ['type' => AuditEventType::SigningKeyRevoked->value],
        ));
    }

    public function testRevokingNeedsItsOwnScopeOnTopOfRotating(): void
    {
        $this->adminToken(['read:signing_keys', 'create:signing_keys']);
        $before = $this->publishedKids();

        self::assertSame(
            StatusCodeInterface::STATUS_FORBIDDEN,
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/rotate', ['revoke' => true])
                ->getStatusCode(),
        );
        self::assertSame($before, $this->publishedKids(), 'Refused before anything changed.');
        self::assertSame(
            StatusCodeInterface::STATUS_FORBIDDEN,
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/' . $before[0] . '/revoke')
                ->getStatusCode(),
        );
    }

    public function testEachOperationNeedsItsScope(): void
    {
        $this->adminToken(['read:signing_keys']);

        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys')->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_FORBIDDEN,
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/rotate')->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_FORBIDDEN,
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/next')->getStatusCode(),
        );
    }

    public function testARemoteBackendKeepsItsKeysAtTheProvider(): void
    {
        $this->boot([
            'CLAVIA_SIGNING_BACKEND' => 'aws-kms',
            'CLAVIA_SIGNING_KEY_REF' => 'arn:aws:kms:eu-west-1:123456789012:key/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0',
        ]);
        $this->adminToken();

        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys')->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/rotate')->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/next')->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/rotate', ['revoke' => true])
                ->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/any-kid/revoke')->getStatusCode(),
        );
    }

    /** @return list<string> */
    private function publishedKids(): array
    {
        return array_map(static function (array $key): string {
            self::assertIsString($key['kid']);

            return $key['kid'];
        }, $this->publishedKeys());
    }

    /** @return list<array<array-key, mixed>> */
    private function publishedKeys(): array
    {
        $keys = self::json($this->get('/oidc/jwks.json'))['keys'];
        self::assertIsArray($keys);

        return array_map(static function (mixed $key): array {
            self::assertIsArray($key);

            return $key;
        }, array_values($keys));
    }

    private static function assertNoKeyMaterialIn(string $body): void
    {
        // Neither the private parts of an RSA key nor its public modulus: an answer names keys.
        foreach (['"d"', '"p"', '"q"', '"dp"', '"dq"', '"qi"', '"n"', '"e"', 'PRIVATE KEY', 'sealed'] as $part) {
            self::assertStringNotContainsString($part, $body);
        }
    }
}
