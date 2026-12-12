<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\ResourceServer;

use Clavia\Domain\Client\ClientId;
use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\ScopeSet;
use DateTimeImmutable;

/**
 * Permission for one client to request scopes from one API, as its {@see SubjectType} says:
 *
 * - **as itself** (`client`): the whole authorization decision of the Client Credentials grant,
 *   since no person stands behind the request who could have consented to less;
 * - **for a person** (`user`): the most the client's tokens may carry when it acts for someone,
 *   on top of that person's roles and consent, read only on an API whose {@see UserAccess} is
 *   `granted` (docs/design/user-grants.md).
 *
 * One per client, API and subject type: two would be two answers to "may this client ask for this
 * scope", and the more permissive one would always win. The two subject types are kept apart,
 * because "holds this outright" and "may carry this for a person" are different statements.
 */
final readonly class ClientGrant
{
    private function __construct(
        public ClientId $clientId,
        public ResourceServerId $resourceServerId,
        public ScopeSet $scopes,
        public DateTimeImmutable $createdAt,
        public DateTimeImmutable $updatedAt,
        public SubjectType $subject,
    ) {
    }

    /**
     * Grant `$client` the `$scopes` of `$resourceServer`, as itself unless `$subject` says it acts for
     * people.
     *
     * Scopes the API does not define are refused, so a typo fails where it is made and
     * not, months later, as a quietly narrower token.
     *
     * @throws InvalidValue When the API does not define one of the scopes.
     */
    public static function grant(
        ClientId $client,
        ResourceServer $resourceServer,
        ScopeSet $scopes,
        DateTimeImmutable $now,
        SubjectType $subject = SubjectType::Client,
    ): self {
        $undefined = $scopes->without($resourceServer->permissionScopes());
        if (! $undefined->isEmpty()) {
            throw new InvalidValue(sprintf(
                "'%s' does not define: %s.",
                $resourceServer->identifier->value,
                $undefined->toString(),
            ));
        }

        // Created and last written now: storage keeps the first creation date when a grant
        // replaces another, so a replacement only moves `updatedAt`.
        return new self($client, $resourceServer->id, $scopes, $now, $now, $subject);
    }

    /**
     * Rebuild a grant from storage. Not checked against the API: a permission the API
     * has since dropped stays recorded here and is ignored by {@see grantableOn()}.
     */
    public static function reconstitute(
        ClientId $client,
        ResourceServerId $resourceServerId,
        ScopeSet $scopes,
        DateTimeImmutable $createdAt,
        DateTimeImmutable $updatedAt,
        SubjectType $subject,
    ): self {
        return new self($client, $resourceServerId, $scopes, $createdAt, $updatedAt, $subject);
    }

    /**
     * What the client may ask for now: the granted scopes the API still defines.
     *
     * Intersected rather than trusted, so a permission withdrawn from the API takes
     * effect on the next token instead of leaving stale grants to reconcile by hand.
     *
     * @throws InvalidValue When `$resourceServer` is not the API this grant is on.
     */
    public function grantableOn(ResourceServer $resourceServer): ScopeSet
    {
        if (! $resourceServer->id->equals($this->resourceServerId)) {
            throw new InvalidValue('A client grant is only read against the API it is on.');
        }

        return $this->scopes->intersect($resourceServer->permissionScopes());
    }
}
