<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\ResourceServers;

use Clavia\Domain\OAuth2\AccessTokenRepository;
use Clavia\Domain\ResourceServer\ClientGrantRepository;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\SubjectType;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\PageRequest;

/**
 * An API switched to admit only granted applications: every live token held there for people by an
 * application without a user grant is revoked (docs/design/user-grants.md §5.4), since the switch is a
 * removal for each of them. Their refresh tokens are refused at their next use.
 */
final readonly class WithdrawUngrantedTokens
{
    public function __construct(
        private ClientGrantRepository $grants,
        private AccessTokenRepository $tokens,
        private Clock $clock,
    ) {
    }

    /**
     * @return int How many tokens were revoked.
     */
    public function __invoke(ResourceServer $api): int
    {
        $kept = [];
        $page = 1;
        do {
            $grants = $this->grants->forResourceServer(
                $api->id,
                SubjectType::User,
                PageRequest::of($page++, PageRequest::MAX_PER_PAGE),
            );
            foreach ($grants->items as $grant) {
                $kept[] = $grant->clientId;
            }
        } while (count($kept) < $grants->total && $grants->items !== []);

        return $this->tokens->revokeHeldForPeopleExcept($api->identifier, $kept, $this->clock->now());
    }
}
