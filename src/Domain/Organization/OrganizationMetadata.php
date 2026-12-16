<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Organization;

use Clavia\Domain\Shared\InvalidValue;
use Clavia\Domain\Shared\OperatorMetadata;

/**
 * Facts operators keep about an organisation (a plan, a region, a customer number), as a JSON object: the rules of an
 * account's `app_metadata` ({@see OperatorMetadata}), written by operators alone, replaced whole. Facts, never
 * secrets: custom claims may copy them into tokens in a later slice.
 */
final readonly class OrganizationMetadata
{
    /** @param non-empty-string $json The canonical encoding of a JSON object. */
    private function __construct(private string $json)
    {
    }

    public static function empty(): self
    {
        return new self('{}');
    }

    /**
     * @throws InvalidValue
     */
    public static function fromJson(string $json): self
    {
        return new self(OperatorMetadata::canonical($json, "The organization's metadata"));
    }

    /** @return non-empty-string */
    public function toJson(): string
    {
        return $this->json;
    }

    public function equals(self $other): bool
    {
        return $this->json === $other->json;
    }
}
