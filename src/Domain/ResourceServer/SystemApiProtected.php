<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\ResourceServer;

use DomainException;

/**
 * A change that would make a system API — one the server itself depends on — unusable,
 * and with it the means of undoing the change.
 */
final class SystemApiProtected extends DomainException
{
    public static function permissions(ResourceServer $api): self
    {
        return new self(sprintf(
            "The permissions of the system API '%s' are defined by the server itself. "
            . 'Run `clavia management-api:register` to restore them.',
            $api->identifier->value,
        ));
    }

    public static function authorization(ResourceServer $api): self
    {
        return new self(sprintf(
            "The system API '%s' takes no fine-grained authorization: what may be done there is its "
            . "permissions' to say.",
            $api->identifier->value,
        ));
    }

    public static function policies(ResourceServer $api): self
    {
        return new self(sprintf(
            "The system API '%s' always enforces roles: without them, every permission it defines "
            . 'would be issued to anybody who can sign in.',
            $api->identifier->value,
        ));
    }

    public static function consent(ResourceServer $api): self
    {
        return new self(sprintf(
            "The system API '%s' never asks for consent: only first-party applications can reach it.",
            $api->identifier->value,
        ));
    }

    public static function deletion(ResourceServer $api): self
    {
        return new self(sprintf(
            "The system API '%s' is required by the server itself and cannot be deleted: "
            . 'doing so would revoke the credentials needed to restore it.',
            $api->identifier->value,
        ));
    }

    public static function grants(ResourceServer $api, SubjectType $subject = SubjectType::Client): self
    {
        return new self(sprintf(
            "The system API '%s' is granted from the shell only: "
            . '`clavia clients:grant <client_id> --audience %s%s --scope "…"`.',
            $api->identifier->value,
            $api->identifier->value,
            $subject === SubjectType::User ? ' --for-people' : '',
        ));
    }

    public static function userAccess(ResourceServer $api): self
    {
        return new self(sprintf(
            "Which applications may act for people on the system API '%s' is chosen from the shell only: "
            . '`clavia apis:user-access %s all|granted`.',
            $api->identifier->value,
            $api->identifier->value,
        ));
    }
}
