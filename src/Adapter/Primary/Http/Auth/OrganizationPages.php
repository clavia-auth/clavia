<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Auth;

use Clavia\Adapter\Primary\Http\Shared\HtmlPage;
use Clavia\Adapter\Primary\Http\Shared\Message;
use Clavia\Application\OAuth2\Organization\OrganizationChoicePage;
use Fig\Http\Message\StatusCodeInterface;

/**
 * The organisation picker's view model (docs/design/multi-tenancy-organisations.md §5.1, step 3): one button per
 * organisation the person belongs to, each a POST naming it.
 */
final class OrganizationPages
{
    public const string PATH = '/auth/organization';

    private function __construct()
    {
    }

    /**
     * The picker's own address for the request held under `$loginState`.
     *
     * @param non-empty-string $loginState
     */
    public static function address(#[\SensitiveParameter] string $loginState): string
    {
        return self::PATH . '?' . http_build_query(['state' => $loginState], '', '&', PHP_QUERY_RFC3986);
    }

    public static function choice(
        OrganizationChoicePage $choice,
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
    ): HtmlPage {
        $organizations = [];
        foreach ($choice->organizations as $organization) {
            $organizations[] = [
                'id' => $organization->id->value,
                'displayName' => $organization->displayName,
            ];
        }

        return new HtmlPage(
            template: 'auth::organization',
            title: Message::of('organization.title'),
            heading: Message::of('organization.title'),
            returnTo: self::address($choice->loginState),
            variables: [
                'loginState' => $choice->loginState,
                'organizations' => $organizations,
            ],
            error: $error,
            status: $status,
            // The choice goes back to the authorization request, which may end at the application's redirect URI.
            formOrigins: $choice->formOrigins,
            // "Choose an organization for Acme Reports", named from the look the page wears, as the login page is.
            brandedHeading: Message::of('organization.heading'),
        );
    }
}
