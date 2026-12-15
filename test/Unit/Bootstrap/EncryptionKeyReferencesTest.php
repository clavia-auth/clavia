<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Bootstrap;

use Clavia\Bootstrap\EncryptionKeyReferences;
use Clavia\Configuration\InvalidSettings;
use Clavia\Configuration\Settings;
use ClaviaTest\Support\TestEnvironment;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\DoesNotPerformAssertions;
use PHPUnit\Framework\TestCase;

/** Each encryption key reference names one key version for good, in its provider's form, at boot (#396). */
final class EncryptionKeyReferencesTest extends TestCase
{
    private const string ARN = 'arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-123456789001';
    private const string ARN2 = 'arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-123456789002';
    private const string ARN3 = 'arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-123456789003';
    private const array AWS = ['CLAVIA_SIGNING_BACKEND' => 'aws-kms', 'CLAVIA_SIGNING_KEY_REF' => self::ARN];

    #[DoesNotPerformAssertions]
    public function testKeyVersionsArePassed(): void
    {
        // Refused, any of these would throw.
        EncryptionKeyReferences::check(self::settings(self::AWS + [
            'CLAVIA_ENCRYPTION_KEY_REF' => self::ARN2,
            'CLAVIA_ENCRYPTION_NEXT_KEY_REF' => self::ARN3,
        ]));
        EncryptionKeyReferences::check(self::settings([
            'CLAVIA_SIGNING_BACKEND' => 'gcp-kms',
            'CLAVIA_SIGNING_KEY_REF' => 'projects/p/locations/l/keyRings/r/cryptoKeys/sign/cryptoKeyVersions/1',
            'CLAVIA_ENCRYPTION_KEY_REF' => 'projects/p/locations/l/keyRings/r/cryptoKeys/enc/cryptoKeyVersions/2',
        ]));
        EncryptionKeyReferences::check(self::settings([]));
    }

    /** @return iterable<string, array{0: array<string, string>}> */
    public static function unusable(): iterable
    {
        yield 'an AWS alias' => [self::AWS + ['CLAVIA_ENCRYPTION_KEY_REF' => 'alias/clavia-requests']];
        yield 'a Cloud KMS key, not a version' => [[
            'CLAVIA_SIGNING_BACKEND' => 'gcp-kms',
            'CLAVIA_SIGNING_KEY_REF' => 'projects/p/locations/l/keyRings/r/cryptoKeys/sign/cryptoKeyVersions/1',
            'CLAVIA_ENCRYPTION_KEY_REF' => 'projects/p/locations/l/keyRings/r/cryptoKeys/enc',
        ]];
        yield 'an unversioned Key Vault key' => [[
            'CLAVIA_SIGNING_BACKEND' => 'azure-key-vault',
            'CLAVIA_SIGNING_KEY_REF' => 'https://v.vault.azure.net/keys/sign/0123456789abcdef0123456789abcdef',
            'CLAVIA_ENCRYPTION_KEY_REF' => 'https://v.vault.azure.net/keys/enc',
        ]];
        yield 'a retired alias' => [self::AWS + [
            'CLAVIA_ENCRYPTION_KEY_REF' => self::ARN2,
            'CLAVIA_ENCRYPTION_RETIRED_KEY_REFS' => 'alias/old',
        ]];
    }

    /** @param array<string, string> $variables */
    #[DataProvider('unusable')]
    public function testAnythingElseStopsTheServer(array $variables): void
    {
        $this->expectException(InvalidSettings::class);
        EncryptionKeyReferences::check(self::settings($variables));
    }

    /** @param array<string, string> $variables */
    private static function settings(array $variables): Settings
    {
        return Settings::fromEnvironment($variables + TestEnvironment::variables());
    }
}
