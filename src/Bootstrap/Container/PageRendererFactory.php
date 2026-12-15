<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Bootstrap\Container;

use Clavia\Adapter\Primary\Http\Shared\BrandingChoice;
use Clavia\Adapter\Primary\Http\Shared\LanguageChoice;
use Clavia\Adapter\Primary\Http\Shared\PageLanguage;
use Clavia\Adapter\Primary\Http\Shared\PageRenderer;
use Clavia\Adapter\Primary\Http\Shared\StaticAssets;
use Clavia\Application\Port\Messages;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Configuration\Settings;
use Mezzio\Template\TemplateRendererInterface;
use Psr\Container\ContainerInterface;

final class PageRendererFactory
{
    public function __invoke(ContainerInterface $container): PageRenderer
    {
        /** @var TemplateRendererInterface $templates */
        $templates = $container->get(TemplateRendererInterface::class);

        /** @var LanguageChoice $choice */
        $choice = $container->get(LanguageChoice::class);
        /** @var PageLanguage $language */
        $language = $container->get(PageLanguage::class);
        /** @var Messages $messages */
        $messages = $container->get(Messages::class);

        /** @var BrandingChoice $branding */
        $branding = $container->get(BrandingChoice::class);
        /** @var Settings $settings */
        $settings = $container->get(Settings::class);
        /** @var CurrentHosts $tenant */
        $tenant = $container->get(CurrentHosts::class);

        return new PageRenderer(
            $templates,
            $choice,
            $language,
            $messages,
            $tenant,
            new StaticAssets(),
            $branding,
        );
    }
}
