<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Access;

use Clavia\Adapter\Primary\Http\Management\ContractViolation;
use Clavia\Adapter\Primary\Http\Management\ManagementResponder;
use Clavia\Adapter\Primary\Http\Management\Problem;
use Clavia\Adapter\Primary\Http\OpenApi\Validation\RequestRejected;
use Clavia\Adapter\Primary\Http\Shared\AccessTokenCredentials;
use Clavia\Adapter\Primary\Http\Shared\BearerChallenger;
use Clavia\Adapter\Primary\Http\Shared\ManagementHost;
use Clavia\Application\Authorization\Caller\AuthenticateAuthorizationCaller;
use Clavia\Application\Authorization\Evaluation\EvaluationRefused;
use Clavia\Application\Authorization\Relationships\RelationshipRefused;
use Clavia\Application\Authorization\SpeaksForNoApi;
use Clavia\Application\OAuth2\ProtectedResource\TokenScheme;
use Clavia\Application\Port\DecisionEngineFailed;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\OAuth2\BearerTokenError;
use Clavia\Domain\Shared\InvalidValue;
use Fig\Http\Message\StatusCodeInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * The front door of every `/access/v1/*` route (docs/design/fine-grained-authorization.md §5.2,
 * §5.3), in the Management API's order, each step answering for itself:
 *
 *  1. **Credentials**: an access token in the `Authorization` header and nowhere else, `Bearer`, or
 *     `DPoP` with its proof (RFC 9449 §7.1); none is a bare challenge, 401.
 *  2. **The token**: live, issued for the Authorization API, its subject usable
 *     ({@see AuthenticateAuthorizationCaller}; `invalid_token`, 401), the audience before any scope.
 *  3. **The scope** the operation's `security` names in `docs/openapi/authorization-api.yaml`
 *     (`insufficient_scope`, 403).
 *  4. **The request** against the contract: 400 (as AuthZEN 1.0 §10.1.1 asks of its own operations)
 *     or 415, every violation listed. A question that cannot be asked is 400 too.
 *
 * A request's `X-Request-ID` is echoed on every answer (AuthZEN 1.0 §10.1.3), when it is one a header
 * can carry back.
 *
 * The handler then gets an {@see AccessRequest}. The use cases' expected refusals become problem
 * documents here: a client speaking for no API is 403, a relationship refused 422 pointing at it,
 * and the decision engine not answering 503 — never a decision, never a write assumed done.
 */
final readonly class AccessApiMiddleware implements MiddlewareInterface
{
    /**
     * @param CurrentHosts $tenant Whose API this is: its management origin is what a DPoP proof's `htu` starts
     *                            with, and its management host the only one the API answers on.
     */
    public function __construct(
        private AccessContract $contract,
        private AuthenticateAuthorizationCaller $authenticate,
        private BearerChallenger $challenger,
        private ManagementResponder $responder,
        private CurrentHosts $tenant,
    ) {
    }

    /** What an `X-Request-ID` echoed back may be: visible ASCII, at most 256 characters. */
    private const string REQUEST_ID = '/^[\x21-\x7E]{1,256}$/D';

    #[\Override]
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $response = $this->answer($request, $handler);
        $id = $request->getHeaderLine('X-Request-ID');

        return preg_match(self::REQUEST_ID, $id) === 1 ? $response->withHeader('X-Request-ID', $id) : $response;
    }

    private function answer(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $hosts = $this->tenant->hosts();
        $elsewhere = ManagementHost::refusal($request, $hosts);
        if ($elsewhere !== null) {
            return $elsewhere;
        }
        $operation = $this->contract->operationFor($request) ?? throw new LogicException(sprintf(
            '%s %s is routed but not described in the Authorization API contract.',
            $request->getMethod(),
            $request->getUri()->getPath(),
        ));

        $credentials = null;
        try {
            $credentials = AccessTokenCredentials::fromRequest($request);
            if ($credentials === null) {
                return $this->challenger->missing();
            }
            $method = $request->getMethod();
            assert($method !== '');
            // The URL a DPoP proof names: this API's origin, never the request's, and the routed path.
            $url = $hosts->managementOrigin() . $request->getUri()->getPath();
            $caller = ($this->authenticate)($credentials, $method, $url);
            $caller->require($this->contract->requiredPermission($operation));
        } catch (BearerTokenError $error) {
            return $this->challenger->refuse($error, $credentials->scheme ?? TokenScheme::Bearer);
        }

        try {
            $validated = $this->contract->validateRequest($request);
        } catch (RequestRejected $rejection) {
            return $this->responder->problem(ContractViolation::problem($rejection));
        }

        try {
            return $handler->handle(new AccessRequest($caller, $validated)->attachTo($request));
        } catch (SpeaksForNoApi $refusal) {
            return $this->responder->problem(
                new Problem(StatusCodeInterface::STATUS_FORBIDDEN, $refusal->getMessage()),
            );
        } catch (EvaluationRefused $refusal) {
            return $this->responder->problem(
                new Problem(StatusCodeInterface::STATUS_BAD_REQUEST, $refusal->getMessage()),
            );
        } catch (RelationshipRefused $refusal) {
            return $this->responder->problem(self::refused($refusal));
        } catch (InvalidValue $refusal) {
            return $this->responder->problem(
                new Problem(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $refusal->getMessage()),
            );
        } catch (DecisionEngineFailed) {
            // Logged by the adapter, by operation and reason. Fail closed: nothing to assume.
            return $this->responder->problem(new Problem(
                StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE,
                'The decision engine cannot answer now; nothing was done. Try again later.',
            ));
        }
    }

    private static function refused(RelationshipRefused $refusal): Problem
    {
        $error = ['detail' => $refusal->getMessage()];
        if ($refusal->pointer !== '') {
            $error = ['pointer' => $refusal->pointer] + $error;
        } elseif ($refusal->parameter !== '') {
            $error = ['parameter' => $refusal->parameter] + $error;
        }

        return new Problem(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $refusal->getMessage(), [$error]);
    }
}
