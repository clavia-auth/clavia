<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Primary\Cli;

use Clavia\Adapter\Primary\Cli\GenerateSigningKeyCommand;
use Clavia\Adapter\Primary\Cli\ListSigningKeysCommand;
use Clavia\Adapter\Primary\Cli\RevokeSigningKeyCommand;
use Clavia\Adapter\Primary\Cli\RotateSigningKeyCommand;
use Clavia\Application\Oidc\Keys\GenerateSigningKey;
use Clavia\Application\Oidc\Keys\ListSigningKeys;
use Clavia\Application\Oidc\Keys\PrepareNextSigningKey;
use Clavia\Application\Oidc\Keys\RevokeSigningKey;
use Clavia\Application\Oidc\Keys\RotateAndRevokeSigningKey;
use Clavia\Application\Oidc\Keys\RotateSigningKey;
use Clavia\Domain\Oidc\SigningAlgorithm;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryAccessTokenRepository;
use ClaviaTest\Support\Fake\InMemoryDomainEvents;
use ClaviaTest\Support\Fake\InMemorySigningKeyCertificates;
use ClaviaTest\Support\Fake\InMemorySigningKeys;
use ClaviaTest\Support\Fake\InMemoryTransactionManager;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

final class SigningKeyCommandsTest extends TestCase
{
    private FrozenClock $clock;
    private InMemorySigningKeys $keys;

    #[\Override]
    protected function setUp(): void
    {
        $this->clock = new FrozenClock('2026-01-15T10:00:00Z');
        $this->keys = new InMemorySigningKeys($this->clock);
    }

    public function testGenerateCreatesTheFirstKeyAndSaysWhichOne(): void
    {
        $tester = $this->generate();

        self::assertSame(Command::SUCCESS, $tester->execute([]));
        self::assertSame(
            "Created signing key {$this->keys->activeKey()->kid} (RS256). It signs from now on; a next key is "
            . "published beside it (`clavia keys:list`).\n",
            $tester->getDisplay(true),
        );
        self::assertNotNull($this->keys->nextKey());
    }

    public function testGenerateNextMakesANextKeyForAServerThatHasNone(): void
    {
        // As a server upgraded with an active key, made before next keys existed.
        $this->keys->create(SigningAlgorithm::RS256, $this->clock->now());
        $tester = $this->generate();

        self::assertSame(Command::SUCCESS, $tester->execute(['--next' => true]));
        $next = $this->keys->nextKey();
        self::assertNotNull($next);
        self::assertStringContainsString("Created next signing key {$next->kid} (RS256).", $tester->getDisplay(true));

        $again = $this->generate();
        self::assertSame(Command::FAILURE, $again->execute(['--next' => true]));
        self::assertStringContainsString('Rotate to promote it', $again->getDisplay(true));
    }

    public function testGenerateRefusesToReplaceAnActiveKey(): void
    {
        $this->generate()->execute([]);
        $tester = $this->generate();

        self::assertSame(Command::FAILURE, $tester->execute([]));
        self::assertStringContainsString('Run `clavia keys:rotate`', $tester->getDisplay(true));
        self::assertCount(2, $this->keys->all(), 'The active key and the next key, nothing more.');
    }

    public function testRotateSaysWhichKeySignsAndUntilWhenTheOldOneIsPublished(): void
    {
        $this->generate()->execute([]);
        $old = $this->keys->activeKey()->kid;
        $promoted = $this->keys->nextKey()?->kid;
        $tester = $this->rotate();

        self::assertSame(Command::SUCCESS, $tester->execute([]));
        self::assertSame($promoted, $this->keys->activeKey()->kid, 'The next key took over.');
        self::assertSame(
            "Signing key {$promoted} is now active.\n"
            . "Signing key {$old} is retired and stays in the JWKS until 2026-01-15T11:00:00+00:00.\n"
            . "Signing key {$this->keys->nextKey()?->kid} is the next key: published from now on, it signs once "
            . "the next rotation promotes it.\n",
            $tester->getDisplay(true),
        );
    }

    public function testRotateWithNothingToRetireSaysSo(): void
    {
        $tester = $this->rotate();

        self::assertSame(Command::SUCCESS, $tester->execute([]));
        self::assertStringContainsString('There was no active key to retire.', $tester->getDisplay(true));
    }

    public function testRotateAndRevokeSaysWhichKeysLeftTheJwksAtOnce(): void
    {
        $this->generate()->execute([]);
        $old = $this->keys->activeKey()->kid;
        $next = $this->keys->nextKey()?->kid;
        $tester = $this->rotate();

        self::assertSame(Command::SUCCESS, $tester->execute(['--revoke' => true]));
        $display = $tester->getDisplay(true);
        self::assertNotSame($next, $this->keys->activeKey()->kid, 'A fresh key, never the next one.');
        self::assertStringContainsString("Signing key {$old} (was active) is revoked", $display);
        self::assertStringContainsString("Signing key {$next} (was next) is revoked", $display);
        self::assertStringNotContainsString('There was no active key to retire.', $display);
    }

    public function testRevokeWithdrawsARetiredKeyAndRefusesTheActiveOne(): void
    {
        $this->generate()->execute([]);
        $old = $this->keys->activeKey()->kid;
        $this->rotate()->execute([]);

        $tester = $this->revoke();
        self::assertSame(Command::SUCCESS, $tester->execute(['kid' => $old]));
        self::assertStringContainsString("Signing key {$old} is revoked", $tester->getDisplay(true));

        $refused = $this->revoke();
        self::assertSame(Command::FAILURE, $refused->execute(['kid' => $this->keys->activeKey()->kid]));
        self::assertStringContainsString('keys:rotate --revoke', $refused->getDisplay(true));
        $unknown = $this->revoke();
        self::assertSame(Command::FAILURE, $unknown->execute(['kid' => 'no-such-key']));
    }

    public function testListShowsEachKeyAndWhetherItIsPublished(): void
    {
        $this->generate()->execute([]);
        $first = $this->keys->activeKey()->kid;
        $this->rotate()->execute([]);
        $this->clock->advance(3600);

        $tester = $this->list();

        self::assertSame(Command::SUCCESS, $tester->execute([]));
        $display = $tester->getDisplay(true);
        self::assertStringContainsString($this->keys->activeKey()->kid, $display);
        self::assertMatchesRegularExpression(
            '/' . preg_quote($first, '/') . '.*retired.*no, since 2026-01-15T11:00:00/',
            $display,
        );
        self::assertMatchesRegularExpression('/active .*\| yes/', $display);
        self::assertMatchesRegularExpression('/next .*\| yes, since .*, signs nothing yet/', $display);
    }

    public function testListWithNoKeySaysHowToCreateOne(): void
    {
        $tester = $this->list();

        self::assertSame(Command::SUCCESS, $tester->execute([]));
        self::assertStringContainsString('Run `clavia keys:generate`', $tester->getDisplay(true));
    }

    private function list(): CommandTester
    {
        return new CommandTester(new ListSigningKeysCommand(
            new ListSigningKeys($this->keys, $this->clock, new InMemorySigningKeyCertificates($this->keys), 86_400),
        ));
    }

    private function generate(): CommandTester
    {
        return new CommandTester(new GenerateSigningKeyCommand(
            new GenerateSigningKey(
                $this->keys,
                new InMemoryTransactionManager(),
                $this->clock,
                SigningAlgorithm::RS256,
                new InMemoryDomainEvents(),
                new InMemorySigningKeyCertificates($this->keys),
            ),
            new PrepareNextSigningKey(
                $this->keys,
                new InMemoryTransactionManager(),
                $this->clock,
                SigningAlgorithm::RS256,
                new InMemoryDomainEvents(),
                new InMemorySigningKeyCertificates($this->keys),
            ),
        ));
    }

    private function rotate(): CommandTester
    {
        return new CommandTester(new RotateSigningKeyCommand(
            new RotateSigningKey(
                $this->keys,
                new InMemoryTransactionManager(),
                $this->clock,
                SigningAlgorithm::RS256,
                3600,
                new InMemoryDomainEvents(),
                new InMemorySigningKeyCertificates($this->keys),
            ),
            new RotateAndRevokeSigningKey(
                $this->keys,
                new InMemoryAccessTokenRepository(),
                new InMemoryTransactionManager(),
                $this->clock,
                SigningAlgorithm::RS256,
                new InMemoryDomainEvents(),
                new InMemorySigningKeyCertificates($this->keys),
            ),
        ));
    }

    private function revoke(): CommandTester
    {
        return new CommandTester(new RevokeSigningKeyCommand(new RevokeSigningKey(
            $this->keys,
            new InMemoryAccessTokenRepository(),
            new InMemoryTransactionManager(),
            $this->clock,
            new InMemoryDomainEvents(),
            new InMemorySigningKeyCertificates($this->keys),
        )));
    }
}
