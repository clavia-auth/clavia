<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Domain\Organization;

use Clavia\Domain\Organization\Organization;
use Clavia\Domain\Organization\OrganizationId;
use Clavia\Domain\Organization\OrganizationMetadata;
use Clavia\Domain\Organization\OrganizationName;
use Clavia\Domain\Shared\InvalidValue;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** An organisation's rules (docs/design/multi-tenancy-organisations.md §2): its id, name, display name and metadata. */
final class OrganizationTest extends TestCase
{
    public function testAnIdIsOrgAndSixteenLettersAndDigits(): void
    {
        self::assertSame('org_K4q8Zt2Lm6Xp9Wd3', OrganizationId::fromString('org_K4q8Zt2Lm6Xp9Wd3')->value);
        $refused = ['', 'org_short', 'rol_K4q8Zt2Lm6Xp9Wd3', 'org_K4q8Zt2Lm6Xp9Wd3x', "org_K4q8Zt2Lm6Xp9Wd3\n"];
        foreach ($refused as $value) {
            try {
                OrganizationId::fromString($value);
                self::fail($value . ' is no organisation id.');
            } catch (InvalidValue $refusal) {
                self::assertStringStartsWith('An organization id is "org_"', $refusal->getMessage());
            }
        }
    }

    /** @return iterable<string, array{string}> */
    public static function names(): iterable
    {
        yield 'one character' => ['a'];
        yield 'letters, digits, hyphens and underscores' => ['acme-reports_eu2'];
        yield 'starting with a digit' => ['3m'];
        yield 'fifty characters' => [str_repeat('a', 50)];
    }

    #[DataProvider('names')]
    public function testANameIsALowerCaseLabel(string $name): void
    {
        self::assertSame($name, OrganizationName::fromString($name)->value);
    }

    /** @return iterable<string, array{string}> */
    public static function refusedNames(): iterable
    {
        yield 'empty' => [''];
        yield 'capitals' => ['Acme'];
        yield 'a space' => ['acme reports'];
        yield 'starting with a hyphen' => ['-acme'];
        yield 'starting with an underscore' => ['_acme'];
        yield 'a dot' => ['acme.eu'];
        yield 'fifty-one characters' => [str_repeat('a', 51)];
        yield 'a trailing newline' => ["acme\n"];
    }

    #[DataProvider('refusedNames')]
    public function testAnythingElseIsNoName(string $name): void
    {
        $this->expectException(InvalidValue::class);

        OrganizationName::fromString($name);
    }

    public function testADisplayNameIsOneToTwoHundredAndFiftyFiveCharactersOnOneLine(): void
    {
        self::assertSame('Initech', self::organization('Initech')->displayName);
        self::assertSame(str_repeat('é', 255), self::organization(str_repeat('é', 255))->displayName);
        foreach (['', '   ', str_repeat('a', 256), "Initech\nLtd", "Initech\tLtd"] as $refused) {
            try {
                self::organization($refused);
                self::fail('Refused: ' . var_export($refused, true));
            } catch (InvalidValue $refusal) {
                self::assertSame(
                    "An organization's display name is 1 to 255 characters on one line.",
                    $refusal->getMessage(),
                );
            }
        }
    }

    public function testAChangeKeepsTheIdAndHoldsTheDisplayNameToItsRules(): void
    {
        $organization = self::organization('Initech');

        $changed = $organization->renamed(OrganizationName::fromString('initrode'))->displayedAs('Initrode')
            ->withMetadata(OrganizationMetadata::fromJson('{"plan":"gold"}'));

        self::assertTrue($changed->id->equals($organization->id));
        self::assertSame(['initrode', 'Initrode', '{"plan":"gold"}'], [
            $changed->name->value,
            $changed->displayName,
            $changed->metadata->toJson(),
        ]);
        $this->expectException(InvalidValue::class);
        $organization->displayedAs('');
    }

    public function testMetadataFollowsTheRulesOfAnAccountsApplicationMetadata(): void
    {
        self::assertSame('{"a":1,"b":{"c":[]}}', OrganizationMetadata::fromJson('{"b":{"c":[]},"a":1}')->toJson());
        self::assertSame('{}', OrganizationMetadata::empty()->toJson());
        foreach (
            [
                '[]' => "The organization's metadata is a JSON object.",
                '{"not a key":1}' => "The keys of the organization's metadata are 1 to 64 letters, digits, \"_\" "
                    . 'or "-".',
                '{' => "The organization's metadata is not valid JSON.",
                '{"a":{"b":{"c":{"d":{"e":{"f":1}}}}}}' => "The organization's metadata nests at most 5 levels.",
            ] as $json => $message
        ) {
            try {
                OrganizationMetadata::fromJson($json);
                self::fail('Refused: ' . $json);
            } catch (InvalidValue $refusal) {
                self::assertSame($message, $refusal->getMessage());
            }
        }
    }

    private static function organization(string $displayName): Organization
    {
        return Organization::define(
            OrganizationId::fromString('org_K4q8Zt2Lm6Xp9Wd3'),
            OrganizationName::fromString('initech'),
            $displayName,
            OrganizationMetadata::empty(),
            new DateTimeImmutable('2026-03-09T10:00:00Z'),
        );
    }
}
