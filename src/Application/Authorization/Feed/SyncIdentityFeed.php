<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authorization\Feed;

use Clavia\Application\Port\DecisionEngineFailed;
use Clavia\Application\Port\StoreHeld;
use Clavia\Domain\Authorization\FeedEntry;
use Clavia\Domain\Authorization\IdentityFeedOutbox;
use Clavia\Domain\Shared\Clock;
use DateTimeImmutable;

/**
 * Sends what the identity feed's outbox holds (docs/design/fine-grained-authorization.md §5.4): after
 * the response that queued it, and every minute from `bin/clavia fga:sync`, which picks up what
 * failed. Each entry due is claimed, its subject brought into step, and the entry settled; an entry
 * the engine could not take waits 5 s, a minute, five minutes, then ten minutes at a time, and is
 * never given up. An entry whose store another process is bringing into step goes back, due in a few seconds,
 * no failure counted: it is read once that one is done.
 */
final readonly class SyncIdentityFeed
{
    /** The cron's run: a minute, less the time to start the next one. */
    public const int BUDGET_SECONDS = 50;

    /** A worker's hold on an entry: longer than one entry takes, short enough to lapse soon after a crash. */
    private const int CLAIM_SECONDS = 30;

    private const int ENTRIES_PER_CLAIM = 10;

    /** How long an entry whose store is held waits: about one other entry's reconciliation. */
    private const int HELD_SECONDS = 5;

    /**
     * @param bool $available Whether fine-grained authorization is on (`CLAVIA_FGA_URL`): off, the
     *                        outbox is left as it is.
     */
    public function __construct(
        private IdentityFeedOutbox $outbox,
        private StoreReconciler $reconciler,
        private Clock $clock,
        private bool $available,
    ) {
    }

    /**
     * @param positive-int           $budgetSeconds How long to keep claiming entries.
     * @param DateTimeImmutable|null $until         When to stop instead, the run's across the tenants
     *                                              (docs/design/multi-tenancy.md §5.2).
     */
    public function __invoke(int $budgetSeconds = self::BUDGET_SECONDS, ?DateTimeImmutable $until = null): FeedSynced
    {
        if (! $this->available) {
            return new FeedSynced(0, 0, $this->outbox->pending(), false);
        }
        $deadline = $until ?? $this->clock->now()->modify(sprintf('+%d seconds', $budgetSeconds));
        $sent = 0;
        $failed = 0;

        while ($this->clock->now() < $deadline) {
            $now = $this->clock->now();
            $claimed = $this->outbox->claim(
                $now,
                $now->modify(sprintf('+%d seconds', self::CLAIM_SECONDS)),
                self::ENTRIES_PER_CLAIM,
            );
            if ($claimed === []) {
                break;
            }
            foreach ($claimed as $entry) {
                $outcome = $this->send($entry);
                if ($outcome === true) {
                    ++$sent;
                } elseif ($outcome === false) {
                    ++$failed;
                }
            }
        }

        return new FeedSynced($sent, $failed, $this->outbox->pending(), true);
    }

    private function send(FeedEntry $entry): ?bool
    {
        try {
            $this->reconciler->reconcile($entry->resourceServerId, $entry->subject);
        } catch (StoreHeld) {
            $this->outbox->putBack($entry, $this->clock->now()->modify(sprintf('+%d seconds', self::HELD_SECONDS)));

            return null;
        } catch (DecisionEngineFailed) {
            // Logged by the adapter, by operation and reason; the entry waits its turn.
            $this->outbox->postpone(
                $entry,
                $this->clock->now()->modify(sprintf('+%d seconds', $entry->retryDelay())),
            );

            return false;
        }
        $this->outbox->settle($entry);

        return true;
    }
}
