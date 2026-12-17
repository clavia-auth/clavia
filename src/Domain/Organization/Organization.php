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
use DateTimeImmutable;

/**
 * A company an application serves, inside a tenant (docs/design/multi-tenancy-organisations.md §2, *Organisations*):
 * people of the tenant, of any connection, belong to it as members, and a person may belong to several. A tenant needs
 * none, and an application that ignores organisations never meets one.
 *
 * Its id never changes and is what tokens will carry; its name, unique in the tenant, is what a person or a link types;
 * its display name is what a page shows. Its metadata holds operators' facts about it.
 */
final readonly class Organization
{
    public const int MAX_DISPLAY_NAME_LENGTH = 255;

    private function __construct(
        public OrganizationId $id,
        public OrganizationName $name,
        public string $displayName,
        public OrganizationMetadata $metadata,
        public DateTimeImmutable $createdAt,
    ) {
    }

    /**
     * Create an organisation, or rebuild one from storage: the same rules apply to both.
     *
     * @throws InvalidValue When the display name is blank, longer than 255 characters or not one line.
     */
    public static function define(
        OrganizationId $id,
        OrganizationName $name,
        string $displayName,
        OrganizationMetadata $metadata,
        DateTimeImmutable $createdAt,
    ): self {
        if (
            trim($displayName) === ''
            || ! mb_check_encoding($displayName, 'UTF-8')
            || mb_strlen($displayName, 'UTF-8') > self::MAX_DISPLAY_NAME_LENGTH
            || preg_match('/[\x00-\x1F\x7F]/', $displayName) === 1
        ) {
            throw new InvalidValue("An organization's display name is 1 to 255 characters on one line.");
        }

        return new self($id, $name, $displayName, $metadata, $createdAt);
    }

    public function renamed(OrganizationName $name): self
    {
        return clone($this, ['name' => $name]);
    }

    /**
     * @throws InvalidValue
     */
    public function displayedAs(string $displayName): self
    {
        return self::define($this->id, $this->name, $displayName, $this->metadata, $this->createdAt);
    }

    public function withMetadata(OrganizationMetadata $metadata): self
    {
        return clone($this, ['metadata' => $metadata]);
    }

    /**
     * The claims a token issued for this organisation carries (docs/design/multi-tenancy-organisations.md §2): its id,
     * which never changes, and its name, as Auth0 names them, so applications moving here keep their checks.
     *
     * @return array{org_id: non-empty-string, org_name: non-empty-string}
     */
    public function claims(): array
    {
        return ['org_id' => $this->id->value, 'org_name' => $this->name->value];
    }
}
