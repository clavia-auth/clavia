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
use Clavia\Application\OAuth2\Device\DeviceDecided;
use Clavia\Application\OAuth2\Device\DeviceReview;
use Fig\Http\Message\StatusCodeInterface;

/**
 * The device page's three stages: the code typed, the question put, the answer recorded.
 */
final class DevicePages
{
    public const string PATH = '/auth/device';

    public const string INVALID_CODE = 'device.error.invalid_code';

    public const string TOO_MANY_CODES = 'device.error.too_many_codes';

    public const string STRONGER_SIGN_IN = 'device.error.stronger_sign_in';

    public const string NO_PERMISSION = 'device.error.no_permission';

    public const string NOT_A_MEMBER = 'device.error.not_a_member';

    private function __construct()
    {
    }

    public static function entry(
        string $userCode = '',
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
    ): HtmlPage {
        return new HtmlPage(
            template: 'auth::device',
            title: Message::of('device.entry.title'),
            heading: Message::of('device.entry.title'),
            returnTo: self::PATH,
            variables: ['stage' => 'entry', 'userCode' => $userCode],
            error: $error,
            status: $status,
        );
    }

    public static function review(DeviceReview $review): HtmlPage
    {
        return new HtmlPage(
            template: 'auth::device',
            title: Message::of('device.review.title'),
            // "Allow Lobby TV?": the application the device runs, as this server names it.
            heading: Message::of('device.review.heading', ['application' => $review->clientName]),
            returnTo: self::address($review->userCode),
            variables: [
                'stage' => 'review',
                'userCode' => $review->userCode,
                'email' => $review->email,
                'scopes' => ScopeWording::of($review->oidcScopes, $review->api),
                'organization' => $review->organization,
            ],
        );
    }

    /** The answer recorded, naming the application: connected, or not, and why when it was not the person. */
    public static function done(DeviceDecided $decided): HtmlPage
    {
        return new HtmlPage(
            template: 'auth::device',
            title: Message::of($decided->approved ? 'device.done.connected' : 'device.done.refused'),
            heading: Message::of(
                $decided->approved ? 'device.done.connected.heading' : 'device.done.refused.heading',
                ['application' => $decided->clientName],
            ),
            returnTo: self::PATH,
            variables: ['stage' => 'done', 'approved' => $decided->approved],
            error: match (true) {
                $decided->notAMember => Message::of(self::NOT_A_MEMBER),
                $decided->noPermission => Message::of(self::NO_PERMISSION),
                default => null,
            },
        );
    }

    public static function address(string $userCode): string
    {
        return self::PATH . '?' . http_build_query(['user_code' => $userCode], '', '&', PHP_QUERY_RFC3986);
    }
}
