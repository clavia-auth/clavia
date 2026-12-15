<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Architecture;

use PHPUnit\Framework\TestCase;

/**
 * A use case that changes something and says so does both in one transaction (#459): the trail, the webhook outbox
 * and the identity feed's outbox are written by subscribers, in the use case's transaction, so a change whose
 * recording fails is rolled back with it rather than kept unrecorded.
 *
 * The cheap form of that rule: a class of the application that dispatches a domain event holds a
 * `TransactionManager`, or is listed below with the reason it needs none.
 */
final class EventsInTheirTransactionTest extends TestCase
{
    /** Each class that dispatches outside any transaction of its own, and why. */
    private const array EXEMPT = [
        // A refusal is recorded whatever happens next: a transaction rolling back would take it along.
        'src/Application/Authentication/External/CompleteExternalSignIn.php' => 'records a refusal',
        'src/Application/Authentication/External/Saml/CompleteSamlSignIn.php' => 'records a refusal',
        'src/Application/Authentication/Mfa/CompletePasskeySecondFactor.php' => 'records a refusal',
        'src/Application/Authentication/Passwordless/AnswerPasswordlessCode.php' => 'records a refusal',
        'src/Application/Authentication/Passkey/UsePasskey.php' => 'records a refusal: a counter gone back',
        'src/Application/Authentication/SignIn/SignInWithPasskey.php' => 'records a refusal',
        // Sessions live in Redis, which no transaction of PostgreSQL covers.
        'src/Application/Authentication/Sessions.php' => 'changes a session, in Redis',
        'src/Application/Authentication/SignOut.php' => 'ends sessions, in Redis',
        'src/Application/Authentication/SignOutEverywhere.php' => 'ends sessions, in Redis',
        'src/Application/Oidc/Logout/EndSession.php' => 'ends a session, in Redis',
        // What it records is a mail sent, which no rollback could take back.
        'src/Application/Management/Users/SendPasswordLink.php' => 'records a mail sent',
    ];

    public function testAClassThatDispatchesHoldsATransactionManager(): void
    {
        $offenders = [];
        foreach ($this->dispatching() as $file => $hasTransactions) {
            if (! $hasTransactions && ! isset(self::EXEMPT[$file])) {
                $offenders[] = $file;
            }
        }

        self::assertSame(
            [],
            $offenders,
            'Save the change and dispatch its event in one TransactionManager::transactional(), or say here why not.',
        );
    }

    public function testEveryExemptionIsStillNeeded(): void
    {
        $dispatching = $this->dispatching();
        foreach (array_keys(self::EXEMPT) as $file) {
            self::assertArrayHasKey($file, $dispatching, $file . ' dispatches nothing any more: take it off the list.');
            self::assertFalse(
                $dispatching[$file],
                $file . ' holds a TransactionManager now: take it off the list.',
            );
        }
    }

    /** @return array<string, bool> Each class that dispatches an event, and whether it holds a TransactionManager. */
    private function dispatching(): array
    {
        $found = [];
        foreach (SourceFiles::in(['src/Application']) as $path) {
            $source = (string) file_get_contents($path);
            if (! str_contains($source, 'events->dispatch(')) {
                continue;
            }
            $file = substr($path, strlen(SourceFiles::PROJECT_ROOT) + 1);
            $found[$file] = str_contains($source, 'TransactionManager $transactions');
        }

        return $found;
    }
}
