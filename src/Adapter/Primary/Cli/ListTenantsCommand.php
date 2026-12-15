<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Cli;

use Clavia\Application\Tenancy\DescribedTenant;
use Clavia\Application\Tenancy\ReadTenants;
use Clavia\Application\Tenancy\SystemTenantRequired;
use Clavia\Domain\Shared\PageRequest;
use DateTimeInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/** `clavia tenants:list`: every tenant, newest first, the system tenant included, with its issuer. */
#[AsCommand(name: 'tenants:list', description: 'List the tenants and their issuers.')]
final class ListTenantsCommand extends Command
{
    /** sysexits(3): the command was used incorrectly (`--tenant`). */
    private const int EX_USAGE = 64;

    public function __construct(private readonly ReadTenants $read)
    {
        parent::__construct();
    }

    #[\Override]
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $rows = [];
        $page = 1;
        try {
            do {
                $listed = $this->read->page(PageRequest::of($page++, 100));
                foreach ($listed->items as $described) {
                    $rows[] = self::row($described);
                }
            } while (count($rows) < $listed->total && $listed->items !== []);
        } catch (SystemTenantRequired $refused) {
            $output->writeln('<error>' . $refused->getMessage() . '</error>');

            return self::EX_USAGE;
        }

        new Table($output)->setHeaders(['slug', 'name', 'issuer', 'created'])->setRows($rows)->render();

        return Command::SUCCESS;
    }

    /** @return list<string> */
    private static function row(DescribedTenant $described): array
    {
        return [
            $described->tenant->slug->value ?? '(system)',
            $described->tenant->name->value,
            $described->hosts->issuer,
            $described->tenant->createdAt->format(DateTimeInterface::RFC3339),
        ];
    }
}
