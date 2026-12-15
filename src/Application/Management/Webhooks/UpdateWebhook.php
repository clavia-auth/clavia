<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Webhooks;

use Clavia\Application\Management\NotFound;
use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\OutboundUrls;
use Clavia\Application\Port\TransactionManager;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Webhook\Event\WebhookChanged;
use Clavia\Domain\Webhook\Event\WebhookDisabled;
use Clavia\Domain\Webhook\Event\WebhookEnabled;
use Clavia\Domain\Webhook\EventFilter;
use Clavia\Domain\Webhook\WebhookDisabledReason;
use Clavia\Domain\Webhook\WebhookEndpoint;
use Clavia\Domain\Webhook\WebhookEndpointId;
use Clavia\Domain\Webhook\WebhookEndpointRepository;

/**
 * `PATCH /api/v1/webhooks/{webhook_id}`: change what was sent, leave the rest.
 *
 * The trail says what happened (#448): the settings changed are `webhook.updated`, naming the fields
 * and never their values; switching the endpoint off is `webhook.disabled` by an operator, and on
 * `webhook.enabled`, each its own event, so the trail says which way it went. Asking for the state
 * it is already in switches nothing and records nothing.
 *
 * The endpoint is read locked (`lockForChange()`) and saved in one transaction, so the worker switching it off
 * meanwhile is never undone by this change's older copy (#451). The new URL is checked before, so no row stays
 * locked while its address resolves.
 */
final readonly class UpdateWebhook
{
    public function __construct(
        private WebhookEndpointRepository $endpoints,
        private OutboundUrls $outbound,
        private Clock $clock,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /**
     * @param list<string>|null $events
     *
     * @throws NotFound
     * @throws InvalidValue
     */
    public function __invoke(
        WebhookEndpointId $id,
        ?string $url,
        ?string $description,
        ?array $events,
        ?bool $enabled,
    ): WebhookEndpoint {
        // Unknown first, as ever: a 404 before a refused URL. Then the checks, outside the transaction.
        $this->endpoints->find($id) ?? throw NotFound::of('webhook');
        $checkedUrl = $url === null ? null : WebhookUrl::checked($this->outbound, $url);
        $filter = $events === null ? null : EventFilter::fromStrings($events);

        return $this->transactions->transactional(
            function () use ($id, $checkedUrl, $description, $filter, $enabled): WebhookEndpoint {
                $endpoint = $this->endpoints->lockForChange($id) ?? throw NotFound::of('webhook');
                $now = $this->clock->now();

                if ($checkedUrl !== null) {
                    $endpoint = $endpoint->sendingTo($checkedUrl, $now);
                }
                if ($description !== null) {
                    $endpoint = $endpoint->described($description, $now);
                }
                if ($filter !== null) {
                    $endpoint = $endpoint->listeningTo($filter, $now);
                }
                $wasEnabled = $endpoint->isEnabled;
                if ($enabled !== null) {
                    $endpoint = $endpoint->enabled($enabled, $now);
                }
                $this->endpoints->save($endpoint);

                $changed = array_keys(array_filter([
                    'url' => $checkedUrl !== null,
                    'description' => $description !== null,
                    'events' => $filter !== null,
                ]));
                if ($changed !== []) {
                    $this->events->dispatch(new WebhookChanged($endpoint->id, $changed));
                }
                if ($endpoint->isEnabled !== $wasEnabled) {
                    $this->events->dispatch(
                        $endpoint->isEnabled
                            ? new WebhookEnabled($endpoint->id)
                            : new WebhookDisabled($endpoint->id, WebhookDisabledReason::Operator),
                    );
                }

                return $endpoint;
            },
        );
    }
}
