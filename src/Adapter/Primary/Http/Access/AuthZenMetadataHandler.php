<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Access;

use Clavia\Application\Authorization\Search\SearchAccess;
use Clavia\Application\Tenancy\CurrentHosts;
use Fig\Http\Message\StatusCodeInterface;
use Laminas\Diactoros\Response\JsonResponse;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `GET /.well-known/authzen-configuration` on `management.{domain}` (AuthZEN 1.0 §9): the decision
 * point's metadata, naming exactly the endpoints that exist (§9.1.1: an endpoint left out is one the
 * decision point does not offer). Public, as discovery is.
 */
final readonly class AuthZenMetadataHandler implements RequestHandlerInterface
{
    /** How long a client may keep it: the endpoints change only with a release. */
    public const int CACHE_MAX_AGE = 3600;

    /**
     * @param CurrentHosts $tenant Whose decision point this is: its management origin is the identifier a
     *                            client checks the document names (§9.2.3).
     */
    public function __construct(private CurrentHosts $tenant)
    {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $origin = $this->tenant->hosts()->managementOrigin();

        return new JsonResponse(
            [
                'policy_decision_point' => $origin,
                'access_evaluation_endpoint' => $origin . '/access/v1/evaluation',
                'access_evaluations_endpoint' => $origin . '/access/v1/evaluations',
                'search_subject_endpoint' => $origin . '/access/v1/search/subject',
                'search_resource_endpoint' => $origin . '/access/v1/search/resource',
                'search_action_endpoint' => $origin . '/access/v1/search/action',
                // Clavia's own: a search considers at most this many results (OpenFGA's list maximum).
                'search_max_results' => SearchAccess::MAX_RESULTS,
            ],
            StatusCodeInterface::STATUS_OK,
            ['Cache-Control' => sprintf('public, max-age=%d', self::CACHE_MAX_AGE)],
            JsonResponse::DEFAULT_JSON_FLAGS | JSON_UNESCAPED_SLASHES,
        );
    }
}
