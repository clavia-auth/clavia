<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\Management;

use Clavia\Application\Management\Conflict;
use Clavia\Application\Management\Connections\OidcConfiguration;
use Clavia\Application\Management\Connections\UpdateConnection;
use Clavia\Application\Port\DiscoveredProvider;
use Clavia\Application\Port\OidcDiscovery;
use Clavia\Domain\Connection\Connection;
use Clavia\Domain\Connection\ConnectionName;
use ClaviaTest\Support\Fake\FakeSecretCipher;
use ClaviaTest\Support\Fake\InMemoryConnectionRepository;
use ClaviaTest\Support\Fake\InMemoryDomainEvents;
use ClaviaTest\Support\Fake\InMemoryTransactionManager;
use DateTimeImmutable;
use LogicException;
use PHPUnit\Framework\TestCase;

/**
 * #468: a connection's change is worked out from the connection first read, a new issuer's discovery fetched with no
 * row locked; it is saved only if the connection, locked, is still that one.
 */
final class UpdateConnectionTest extends TestCase
{
    private InMemoryConnectionRepository $connections;
    private InMemoryTransactionManager $transactions;

    #[\Override]
    protected function setUp(): void
    {
        $this->transactions = new InMemoryTransactionManager();
        $this->connections = new InMemoryConnectionRepository();
        $this->connections->transactions = $this->transactions;
        $this->connections->add(Connection::pool(
            ConnectionName::fromString('customers'),
            'Customers',
            true,
            false,
            new DateTimeImmutable('2026-01-15T10:00:00Z'),
        ));
    }

    public function testAChangeIsSavedOnTheConnectionAsItWasRead(): void
    {
        $updated = $this->update()('customers', 'Our customers', null, null);

        self::assertSame('Our customers', $updated->displayName);
        self::assertSame('Our customers', $this->connections->find($updated->name)?->displayName);
    }

    public function testAConnectionChangedMeanwhileIsAConflictAndKeepsTheOtherChange(): void
    {
        // Another operator switches it off while this change is worked out.
        $this->connections->beforeLock = function (): void {
            $current = $this->connections->find(ConnectionName::fromString('customers'));
            self::assertNotNull($current);
            $this->connections->save($current->switched(false, null, null));
        };

        try {
            $this->update()('customers', 'Our customers', null, null);
            self::fail('A change worked out from an older copy was saved.');
        } catch (Conflict) {
        }

        $stored = $this->connections->find(ConnectionName::fromString('customers'));
        self::assertFalse($stored?->isEnabled, 'The other change was lost.');
        self::assertSame('Customers', $stored?->displayName);
    }

    private function update(): UpdateConnection
    {
        return new UpdateConnection(
            $this->connections,
            new OidcConfiguration(
                new class implements OidcDiscovery {
                    #[\Override]
                    public function discover(string $issuer): DiscoveredProvider
                    {
                        throw new LogicException('No discovery here: the change is to a pool.');
                    }
                },
                new FakeSecretCipher(),
            ),
            new InMemoryDomainEvents(),
            $this->transactions,
        );
    }
}
