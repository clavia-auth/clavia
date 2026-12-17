<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Domain\Organization\OrganizationMetadata;
use Clavia\Domain\Organization\OrganizationName;
use Clavia\Domain\Shared\InvalidValue;
use Fig\Http\Message\StatusCodeInterface;

/**
 * An organisation's members as the domain takes them: a value the domain refuses is a `422` pointing at its member
 * (`/name`, `/metadata`), naming the rule broken and never the value.
 */
final class OrganizationFields
{
    private function __construct()
    {
    }

    /** @throws FieldRefused */
    public static function name(JsonObject $body): ?OrganizationName
    {
        $name = $body->string('name');
        try {
            return $name === null ? null : OrganizationName::fromString($name);
        } catch (InvalidValue $refusal) {
            throw new FieldRefused('/name', $refusal->getMessage());
        }
    }

    /** @throws FieldRefused */
    public static function metadata(JsonObject $body): ?OrganizationMetadata
    {
        $json = $body->json('metadata');
        try {
            return $json === null ? null : OrganizationMetadata::fromJson($json);
        } catch (InvalidValue $refusal) {
            throw new FieldRefused('/metadata', $refusal->getMessage());
        }
    }

    /** The refusal, as the Management API answers one: `422`, the member pointed at. */
    public static function problem(FieldRefused $refused): Problem
    {
        return new Problem(
            StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
            ContractViolation::REFUSED,
            [['pointer' => $refused->pointer, 'detail' => $refused->getMessage()]],
        );
    }
}
