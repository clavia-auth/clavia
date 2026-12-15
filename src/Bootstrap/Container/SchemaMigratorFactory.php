<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Secondary\Persistence\Migrations\SqlFileMigrator;
use Clavia\Adapter\Secondary\Persistence\PhpDb\Database;
use Clavia\Adapter\Secondary\Persistence\PhpDb\PostgresUrl;
use Clavia\Configuration\Settings;
use Clavia\Domain\Shared\Clock;
use Psr\Container\ContainerInterface;

final class SchemaMigratorFactory
{
    public function __invoke(ContainerInterface $container): SqlFileMigrator
    {
        /** @var array{clavia: array{project_root: string}} $config */
        $config = $container->get('config');
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);

        // As the owner, never through the application's connection; then the application's role granted.
        return new SqlFileMigrator(
            Database::owner(PostgresUrl::parse($settings->databaseMigrationUrl)),
            $config['clavia']['project_root'] . '/migrations',
            $clock,
            PostgresUrl::parse($settings->databaseUrl)->username,
        );
    }
}
