<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Domain\Webhook\WebhookDisabledReason;
use Clavia\Domain\Webhook\WebhookEndpoint;
use Clavia\Domain\Webhook\WebhookEndpointId;
use Clavia\Domain\Webhook\WebhookEndpointRepository;
use DateTimeImmutable;
use LogicException;

/** Webhook endpoints in memory, in the order they were added, as storage orders them. */
final class InMemoryWebhookEndpointRepository implements WebhookEndpointRepository
{
    use TenantPartitioned;

    /** The arrays kept apart per tenant. */
    private const array PARTITIONED = ['endpoints'];

    /** @var array<string, WebhookEndpoint> By id; keys are for lookup only. */
    private array $endpoints = [];

    /** With a transaction manager, locking outside a transaction is refused, as the real adapter refuses it. */
    public function __construct(private readonly ?InMemoryTransactionManager $transactions = null)
    {
    }

    #[\Override]
    public function holdTheSet(): void
    {
        $this->partition();
        if ($this->transactions !== null && ! $this->transactions->isActive()) {
            throw new LogicException('The webhook endpoints can only be held inside a transaction.');
        }
    }

    #[\Override]
    public function lockForChange(WebhookEndpointId $id): ?WebhookEndpoint
    {
        $this->partition();
        if ($this->transactions !== null && ! $this->transactions->isActive()) {
            throw new LogicException('A webhook endpoint can only be locked inside a transaction.');
        }

        return $this->find($id);
    }

    #[\Override]
    public function find(WebhookEndpointId $id): ?WebhookEndpoint
    {
        $this->partition();
        return $this->endpoints[$id->value] ?? null;
    }

    #[\Override]
    public function all(): array
    {
        $this->partition();
        $all = array_values($this->endpoints);
        usort(
            $all,
            static fn (WebhookEndpoint $a, WebhookEndpoint $b): int
                => [$a->createdAt, $a->id->value] <=> [$b->createdAt, $b->id->value],
        );

        return $all;
    }

    #[\Override]
    public function count(): int
    {
        $this->partition();
        return count($this->endpoints);
    }

    #[\Override]
    public function save(WebhookEndpoint $endpoint): void
    {
        $this->partition();
        $stored = $this->endpoints[$endpoint->id->value] ?? null;
        // As the database does: only switching it on or off resets the failure clock.
        $this->endpoints[$endpoint->id->value] = $stored === null || $stored->isEnabled !== $endpoint->isEnabled
            ? $endpoint
            : self::with(
                $endpoint,
                $stored->failingSince,
                $endpoint->isEnabled,
                $endpoint->disabledReason,
                $endpoint->disabledAt,
            );
    }

    #[\Override]
    public function recordFailure(WebhookEndpointId $id, DateTimeImmutable $now): void
    {
        $this->partition();
        $endpoint = $this->endpoints[$id->value] ?? null;
        if ($endpoint !== null && $endpoint->failingSince === null) {
            $this->endpoints[$id->value] = self::with(
                $endpoint,
                $now,
                $endpoint->isEnabled,
                $endpoint->disabledReason,
                $endpoint->disabledAt,
            );
        }
    }

    #[\Override]
    public function recordSuccess(WebhookEndpointId $id): void
    {
        $this->partition();
        $endpoint = $this->endpoints[$id->value] ?? null;
        if ($endpoint !== null) {
            $this->endpoints[$id->value] = self::with(
                $endpoint,
                null,
                $endpoint->isEnabled,
                $endpoint->disabledReason,
                $endpoint->disabledAt,
            );
        }
    }

    #[\Override]
    public function disableIfFailingSince(
        WebhookEndpointId $id,
        DateTimeImmutable $before,
        DateTimeImmutable $now,
    ): bool {
        $this->partition();
        $endpoint = $this->endpoints[$id->value] ?? null;
        if (
            $endpoint === null
            || ! $endpoint->isEnabled
            || $endpoint->failingSince === null
            || $endpoint->failingSince > $before
        ) {
            return false;
        }
        $this->endpoints[$id->value] = self::with(
            $endpoint,
            $endpoint->failingSince,
            false,
            WebhookDisabledReason::Failing,
            $now,
            $now,
        );

        return true;
    }

    private static function with(
        WebhookEndpoint $endpoint,
        ?DateTimeImmutable $failingSince,
        bool $enabled,
        ?WebhookDisabledReason $reason,
        ?DateTimeImmutable $disabledAt,
        ?DateTimeImmutable $updatedAt = null,
    ): WebhookEndpoint {
        return WebhookEndpoint::reconstitute(
            $endpoint->id,
            $endpoint->url,
            $endpoint->description,
            $endpoint->events,
            $enabled,
            $endpoint->sealedSecret,
            $endpoint->sealedPreviousSecret,
            $endpoint->previousSecretUntil,
            $endpoint->createdAt,
            $updatedAt ?? $endpoint->updatedAt,
            $failingSince,
            $reason,
            $disabledAt,
        );
    }

    #[\Override]
    public function delete(WebhookEndpointId $id): void
    {
        $this->partition();
        unset($this->endpoints[$id->value]);
    }
}
