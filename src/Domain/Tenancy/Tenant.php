<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Domain\Tenancy;

use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\RandomSource;
use DateTimeImmutable;
use InvalidArgumentException;

/**
 * A tenant: an isolated space of identities served by this instance, with its own hosts, issuer,
 * keys and Management API (docs/design/multi-tenancy.md).
 *
 * Today's deployment is the **system tenant**: no slug, the instance's own hosts, created by the
 * migration that brought tenants in. Every other tenant has a slug, which names its hosts and
 * never changes.
 */
final readonly class Tenant
{
    private function __construct(
        public TenantId $id,
        public ?TenantSlug $slug,
        public TenantName $name,
        public DateTimeImmutable $createdAt,
    ) {
    }

    /** A new tenant, served at `auth.{slug}.{root}` and `management.{slug}.{root}`. */
    public static function create(TenantSlug $slug, TenantName $name, Clock $clock, RandomSource $random): self
    {
        return new self(TenantId::generate($random), $slug, $name, $clock->now());
    }

    /**
     * A tenant as storage holds it.
     *
     * @throws InvalidArgumentException When the slug is missing for any tenant but the system one, or
     *                                  given for the system one.
     */
    public static function restore(
        TenantId $id,
        ?TenantSlug $slug,
        TenantName $name,
        DateTimeImmutable $createdAt,
    ): self {
        if ($id->isSystem() !== ($slug === null)) {
            throw new InvalidArgumentException('Only the system tenant has no slug.');
        }

        return new self($id, $slug, $name, $createdAt);
    }

    /** The same tenant under another display name: its id and slug never change. */
    public function renamed(TenantName $name): self
    {
        return new self($this->id, $this->slug, $name, $this->createdAt);
    }

    public function isSystem(): bool
    {
        return $this->slug === null;
    }

    public function identity(): TenantIdentity
    {
        return $this->slug === null ? TenantIdentity::system() : TenantIdentity::of($this->id, $this->slug);
    }
}
