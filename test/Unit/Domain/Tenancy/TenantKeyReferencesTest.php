<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Tenancy;

use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Tenancy\KeyReferences;
use Clavia\Domain\Tenancy\KeyUsage;
use Clavia\Domain\Tenancy\TenantKeyReferences;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** docs/design/multi-tenancy-organisations.md §2, *Keys for tenants other than the system one*. */
final class TenantKeyReferencesTest extends TestCase
{
    public function testAUsagesKeysAreAnActiveOneANextOneAndRetiredOnes(): void
    {
        $keys = KeyReferences::of(KeyUsage::Signing, 'arn:a', 'arn:b', ['arn:c', 'arn:d']);

        self::assertSame(['arn:a', 'arn:b', 'arn:c', 'arn:d'], $keys->all());
        self::assertTrue($keys->equals(KeyReferences::of(KeyUsage::Signing, 'arn:a', 'arn:b', ['arn:c', 'arn:d'])));
        self::assertFalse(
            $keys->equals(KeyReferences::of(KeyUsage::Signing, 'arn:a', null, ['arn:b', 'arn:c', 'arn:d'])),
        );
    }

    /** @return iterable<string, array{KeyUsage, string, ?string, list<string>}> */
    public static function refused(): iterable
    {
        yield 'an empty reference' => [KeyUsage::Signing, '', null, []];
        yield 'a space' => [KeyUsage::Signing, 'arn: a', null, []];
        yield 'too long' => [KeyUsage::Signing, str_repeat('a', 513), null, []];
        yield 'a key twice' => [KeyUsage::Encryption, 'arn:a', 'arn:a', []];
        yield 'the active key retired' => [KeyUsage::Encryption, 'arn:a', null, ['arn:a']];
        yield 'a retired SAML signing key' => [KeyUsage::SamlSigning, 'arn:a', null, ['arn:b']];
        yield 'eleven retired keys' => [KeyUsage::Signing, 'arn:a', null, array_map(
            static fn (int $n): string => 'arn:' . $n,
            range(1, 11),
        )];
    }

    /**
     * @param list<string> $retired
     */
    #[DataProvider('refused')]
    public function testWhatNamesNoUsableSetOfKeysIsRefused(
        KeyUsage $usage,
        string $active,
        ?string $next,
        array $retired,
    ): void {
        $this->expectException(InvalidValue::class);
        KeyReferences::of($usage, $active, $next, $retired);
    }

    public function testAReferenceNamesOneKeyOfOneUsage(): void
    {
        $keys = TenantKeyReferences::none()->with(
            KeyUsage::Signing,
            KeyReferences::of(KeyUsage::Signing, 'arn:a', null, []),
        );

        $this->expectException(InvalidValue::class);
        $keys->with(KeyUsage::Encryption, KeyReferences::of(KeyUsage::Encryption, 'arn:a', null, []));
    }

    public function testTheSamlKeysGoAsAPair(): void
    {
        $signing = TenantKeyReferences::none()->with(
            KeyUsage::SamlSigning,
            KeyReferences::of(KeyUsage::SamlSigning, 'arn:s', 'arn:s2', []),
        );
        $pair = $signing->with(
            KeyUsage::SamlEncryption,
            KeyReferences::of(KeyUsage::SamlEncryption, 'arn:e', 'arn:e2', []),
        );
        $pair->assertTheSamlPair();
        self::assertSame([KeyUsage::SamlSigning, KeyUsage::SamlEncryption], $pair->usages());

        $halfNext = $signing->with(
            KeyUsage::SamlEncryption,
            KeyReferences::of(KeyUsage::SamlEncryption, 'arn:e', null, []),
        );
        foreach ([$signing, $halfNext] as $notAPair) {
            try {
                $notAPair->assertTheSamlPair();
                self::fail('Not a pair.');
            } catch (InvalidValue) {
                self::assertTrue(true);
            }
        }
    }
}
