<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Bootstrap\SigningKeyGrace;
use Clavia\Configuration\Settings;
use Clavia\Domain\Audit\AuditEventType;
use Clavia\Domain\ResourceServer\AccessTokenFormat;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use Clavia\Domain\Shared\Digest;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\TestStorage;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use DateTimeImmutable;
use DateTimeZone;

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

    public function testTheActiveKeySaysWhenItWouldLeaveTheJwksWereItRotatedNow(): void
    {
        $clock = $this->freezeClock('2026-03-10T09:00:00Z');
        $this->adminToken();
        $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/next');
        $listed = self::document($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys'));
        $byStatus = [];
        foreach ($listed as $key) {
            self::assertIsArray($key);
            self::assertIsString($key['status']);
            $byStatus[$key['status']] = $key;
        }
        $grace = SigningKeyGrace::seconds($this->container()->get(Settings::class));
        self::assertSame(
            $clock->now()->modify(sprintf('+%d seconds', $grace))->format('Y-m-d\TH:i:s\Z'),
            self::utc($byStatus['active']['retires_until']),
        );
        self::assertNull($byStatus['next']['retires_until'], 'A rotation promotes the next key: it retires nothing.');

        $rotation = self::document($this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/rotate'));

        self::assertIsArray($rotation['retired']);
        self::assertSame(
            self::utc($byStatus['active']['retires_until']),
            self::utc($rotation['retired']['published_until']),
            'What the list foretold is what the rotation did.',
        );
        foreach (self::document($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys')) as $key) {
            self::assertIsArray($key);
            self::assertArrayHasKey('retires_until', $key);
            self::assertSame($key['status'] === 'active', $key['retires_until'] !== null);
        }
    }

    public function testARevocationIsCountedBeforehandAndRevokesWhatWasCounted(): void
    {
        // docs/design/signing-key-rotation.md §5.2: the dry run the revoke dialog asks for, by the revocation's rule.
        $this->adminToken();
        $this->container()->get(ResourceServerRepository::class)
            ->save($this->machineApi()->issuingAccessTokensAs(AccessTokenFormat::Jwt));
        $kid = $this->activeKid();
        $tokens = [];
        foreach (range(1, 3) as $_) {
            $issued = self::json($this->requestMachineToken());
            self::assertIsString($issued['access_token']);
            $tokens[] = $issued['access_token'];
        }
        // One recorded before the signing kid was kept: estimated, by when the key signed.
        TestStorage::database()->execute(
            'UPDATE oauth2_access_tokens SET signing_kid = NULL WHERE token_hash = :hash',
            ['hash' => Digest::of($tokens[2])->toString()],
        );
        $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/rotate');

        $preview = $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys/' . $kid . '/revocation');

        self::assertSame(StatusCodeInterface::STATUS_OK, $preview->getStatusCode(), (string) $preview->getBody());
        $document = self::document($preview);
        self::assertSame($kid, $document['kid']);
        self::assertSame('retired', $document['status']);
        self::assertIsString($document['signed_from']);
        self::assertIsString($document['signed_until']);
        self::assertSame(['exact' => 2, 'estimated' => 1], $document['access_tokens']);
        $live = 'SELECT count(*) FROM oauth2_access_tokens WHERE revoked_at IS NULL AND audience = :audience';
        $machine = ['audience' => self::TEST_M2M_AUDIENCE];
        self::assertSame(3, (int) TestStorage::database()->fetchValue($live, $machine));
        self::assertSame(0, (int) TestStorage::database()->fetchValue(
            'SELECT count(*) FROM audit_events WHERE type = :type',
            ['type' => AuditEventType::SigningKeyRevoked->value],
        ), 'A dry run revokes nothing, and records nothing.');

        $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/' . $kid . '/revoke');

        self::assertSame(0, (int) TestStorage::database()->fetchValue($live, $machine));
        $after = self::document(
            $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys/' . $kid . '/revocation'),
        );
        self::assertSame(['revoked', ['exact' => 0, 'estimated' => 0]], [$after['status'], $after['access_tokens']]);
    }

    public function testTheActiveKeysRevocationCountsUpToNowAndTheNextKeyCountsNothing(): void
    {
        $this->adminToken();
        $this->container()->get(ResourceServerRepository::class)
            ->save($this->machineApi()->issuingAccessTokensAs(AccessTokenFormat::Jwt));
        $this->requestMachineToken();
        $next = self::document($this->api(RequestMethodInterface::METHOD_POST, '/api/v1/signing-keys/next'));
        self::assertIsString($next['kid']);

        $kid = $this->activeKid();
        $active = self::document(
            $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys/' . $kid . '/revocation'),
        );
        $unsigned = self::document(
            $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys/' . $next['kid'] . '/revocation'),
        );

        self::assertSame(['active', ['exact' => 1, 'estimated' => 0]], [$active['status'], $active['access_tokens']]);
        self::assertSame(
            ['next', null, null, ['exact' => 0, 'estimated' => 0]],
            [$unsigned['status'], $unsigned['signed_from'], $unsigned['signed_until'], $unsigned['access_tokens']],
        );
        self::assertSame(
            StatusCodeInterface::STATUS_NOT_FOUND,
            $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys/no-such-key/revocation')
                ->getStatusCode(),
        );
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
            StatusCodeInterface::STATUS_OK,
            $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys/' . $this->activeKid() . '/revocation')
                ->getStatusCode(),
            'A dry run is read with the keys.',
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
        self::assertSame(
            StatusCodeInterface::STATUS_CONFLICT,
            $this->api(RequestMethodInterface::METHOD_GET, '/api/v1/signing-keys/any-kid/revocation')->getStatusCode(),
        );
    }

    /** The active key's `kid`, as the JWKS publishes it first. */
    private function activeKid(): string
    {
        return $this->publishedKids()[0];
    }

    private static function utc(mixed $instant): string
    {
        self::assertIsString($instant);

        return new DateTimeImmutable($instant)->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z');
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
