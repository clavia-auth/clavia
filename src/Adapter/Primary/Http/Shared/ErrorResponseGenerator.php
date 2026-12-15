<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Shared;

use Clavia\Application\Tenancy\ResolveTenant;
use Clavia\Application\Tenancy\TenantScope;
use Clavia\Domain\Shared\SecretGenerator;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Turns an uncaught error into a response that says nothing about it.
 *
 * The cause goes to the log and never to the client, in every environment: an
 * identity provider's stack trace names its tables, its keys' identifiers and the
 * code path an attacker just reached. What the client gets is a reference, logged with
 * the cause, that a person can quote to whoever runs the server.
 *
 * A browser gets a page; anything else a bare `Internal Server Error` in plain text and
 * the reference in `X-Error-Reference`. If even the page fails to render, the plain text
 * is sent instead: the error path must not have errors of its own.
 *
 * The page is the tenant's the request's host names (docs/design/multi-tenancy.md §5.1): the error
 * handler sits outside the tenant's scope, so that a failure to find the tenant is caught too, and
 * by the time an error reaches it that scope has ended. A host naming no tenant (the internal
 * listener's) gets the plain text.
 */
final readonly class ErrorResponseGenerator
{
    public function __construct(
        private StreamFactoryInterface $streams,
        private LoggerInterface $logger,
        private PageRenderer $pages,
        private SecretGenerator $secrets,
        private ResolveTenant $resolve,
        private TenantScope $scope,
    ) {
    }

    public function __invoke(
        Throwable $error,
        ServerRequestInterface $request,
        ResponseInterface $response,
    ): ResponseInterface {
        $reference = $this->secrets->alphanumeric(12);

        $this->logger->error('Uncaught error {reference} while handling {method} {path}: {message}', [
            'reference' => $reference,
            'method' => $request->getMethod(),
            'path' => $request->getUri()->getPath(),
            'message' => $error->getMessage(),
            'exception' => $error,
        ]);

        if (ClientPreference::prefersHtml($request)) {
            try {
                $tenant = $this->scope->entered() ?? $this->resolve->byHost($request->getUri()->getHost());
                if ($tenant !== null) {
                    $page = ErrorPage::internalError($reference)->toHtmlPage(
                        StatusCodeInterface::STATUS_INTERNAL_SERVER_ERROR,
                    );

                    return $this->scope
                        ->within($tenant, fn (): ResponseInterface => $this->pages->render($request, $page))
                        ->withHeader('X-Error-Reference', $reference);
                }
            } catch (Throwable $renderingFailure) {
                $this->logger->error('The error page for {reference} could not be rendered: {message}', [
                    'reference' => $reference,
                    'message' => $renderingFailure->getMessage(),
                    'exception' => $renderingFailure,
                ]);
            }
        }

        return $response
            ->withStatus(StatusCodeInterface::STATUS_INTERNAL_SERVER_ERROR)
            ->withHeader('Content-Type', 'text/plain; charset=utf-8')
            ->withHeader('Cache-Control', 'no-store')
            ->withHeader('X-Error-Reference', $reference)
            ->withBody($this->streams->createStream('Internal Server Error'));
    }
}
