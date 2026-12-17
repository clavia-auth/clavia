<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Branding;

use Clavia\Application\Port\DomainEvents;
use Clavia\Application\Port\StylesheetParser;
use Clavia\Application\Port\StylesheetUnreadable;
use Clavia\Application\Port\TransactionManager;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Branding\CustomCss;
use Clavia\Domain\Branding\CustomCssPolicy;
use Clavia\Domain\Branding\CustomCssRefusal;
use Clavia\Domain\Branding\Event\BrandingChanged;
use Clavia\Domain\Branding\TenantBrandingRepository;

/**
 * `PUT /api/v1/branding/css` (docs/design/multi-tenancy-organisations.md §5.3): the tenant's own stylesheet, held to
 * {@see CustomCssPolicy} and kept as it is written out again from its parse, never as it was sent. In order: over
 * 32 KiB, or a backslash anywhere, is refused before anything is parsed; then what the parser cannot read; then every
 * at-rule, function and `!important` outside the allowlist, all of them at once, each by its line.
 */
final readonly class SetCustomCss
{
    public function __construct(
        private TenantBrandingRepository $branding,
        private StylesheetParser $parser,
        private TenantScope $scope,
        private DomainEvents $events,
        private TransactionManager $transactions,
    ) {
    }

    /** @throws CustomCssRefused */
    public function __invoke(string $css): CustomCss
    {
        $css = CustomCssPolicy::lines($css);
        $refusals = CustomCssPolicy::beforeParsing($css);
        if ($refusals !== []) {
            throw new CustomCssRefused($refusals);
        }
        try {
            $parsed = $this->parser->parse($css);
        } catch (StylesheetUnreadable $unreadable) {
            throw new CustomCssRefused([new CustomCssRefusal($unreadable->at, $unreadable->getMessage())]);
        }
        $refusals = CustomCssPolicy::refusalsIn($parsed);
        if ($refusals !== []) {
            throw new CustomCssRefused($refusals);
        }
        // Read again as it will be served: a text the parser writes out differently from how it read it is refused.
        try {
            $again = $this->parser->parse($parsed->rendered);
        } catch (StylesheetUnreadable) {
            $again = null;
        }
        if ($again === null || ! CustomCssPolicy::readsTheSame($parsed, $again)) {
            throw new CustomCssRefused([new CustomCssRefusal(1, 'The stylesheet cannot be read the same way twice.')]);
        }
        $kept = CustomCss::fromParse($parsed);
        $this->transactions->transactional(function () use ($kept): void {
            if ($this->branding->css()?->version === $kept->version) {
                return;
            }
            $this->branding->saveCss($kept);
            $this->events->dispatch(new BrandingChanged($this->scope->current()->id, ['css']));
        });

        return $kept;
    }
}
