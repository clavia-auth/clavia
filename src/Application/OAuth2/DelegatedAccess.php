<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\OAuth2;

use Clavia\Domain\Client\ClientId;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\SubjectType;
use Clavia\Domain\ResourceServer\UserAccess;
use Clavia\Domain\Shared\ScopeSet;

/**
 * How far an application may act for people on an API (docs/design/user-grants.md §5): read when a
 * person's token is asked for and whenever one is minted, so the two cannot disagree.
 */
final readonly class DelegatedAccess
{
    public function __construct(private ClientGrantRepository $grants)
    {
    }

    /**
     * The most the client's tokens may carry on the API for a person: null for no cap, the API admitting
     * every application; false when it admits only granted ones and the client holds no user grant.
     *
     * @param bool $forIssuance Whether a token is about to be minted under the grant: it is then held until
     *                          the token is stored, so a narrowing cannot miss it. Only inside a transaction.
     */
    public function ceiling(ClientId $client, ResourceServer $api, bool $forIssuance): ScopeSet|false|null
    {
        if ($api->userAccess === UserAccess::All) {
            // User grants on such an API are kept for a later switch, and read by nothing.
            return null;
        }

        $grant = $forIssuance
            ? $this->grants->lockForIssuance($client, $api->id, SubjectType::User)
            : $this->grants->find($client, $api->id, SubjectType::User);

        return $api->delegationCeiling($grant);
    }
}
