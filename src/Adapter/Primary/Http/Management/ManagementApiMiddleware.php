<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Adapter\Primary\Http\OpenApi\Validation\RequestRejected;
use Clavia\Adapter\Primary\Http\Shared\BearerChallenger;
use Clavia\Adapter\Primary\Http\Shared\AccessTokenCredentials;
use Clavia\Adapter\Primary\Http\Shared\ManagementHost;
use Clavia\Application\Audit\AuditContext;
use Clavia\Application\Management\Caller\AuthenticateManagementCaller;
use Clavia\Application\Management\Conflict;
use Clavia\Application\Management\Clients\KeySetUrlRefused;
use Clavia\Application\Management\Clients\RequestObjectEncryptionRefused;
use Clavia\Application\Management\Clients\SignedRequestObjectsRefused;
use Clavia\Application\Management\Connections\OfferPasskeysRefused;
use Clavia\Application\Management\NotFound;
use Clavia\Application\Management\PersonRequired;
use Clavia\Application\Management\ClientGrants\UndefinedScopes;
use Clavia\Application\Management\PolicyCannotBeMet;
use Clavia\Application\OAuth2\ProtectedResource\TokenScheme;
use Clavia\Application\Tenancy\CurrentHosts;
use Clavia\Domain\Connection\BuiltInConnection;
use Clavia\Domain\OAuth2\BearerTokenError;
use Clavia\Domain\ResourceServer\SystemApiProtected;
use Clavia\Domain\Shared\AlreadyExists;
use Clavia\Domain\Shared\InvalidValue;
use Fig\Http\Message\StatusCodeInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use stdClass;

/**
 * The front door of every `/api/v1/*` route: it runs before the route's handler and
 * decides whether the handler runs at all.
 *
 * In this order, each step answering for itself:
 *
 *  1. **Credentials** — an access token in the `Authorization` header, and nowhere else:
 *     `Bearer`, or `DPoP` with its proof (RFC 9449 §7.1); none: a bare challenge, 401.
 *  2. **The token** — live, issued for this API, its subject usable
 *     ({@see AuthenticateManagementCaller}; `invalid_token`, 401). The audience is
 *     checked before any scope: a scope means nothing without one.
 *  3. **The scope** — the one the operation's `security` requirement names in the
 *     contract (`insufficient_scope`, 403).
 *  4. **The request** — readable (JSON syntax, a parameter sent twice), JSON at all
 *     (415), then everything the contract describes: a request built wrong is 400, every
 *     violation listed ({@see ContractViolation}). What a domain rule refuses of a
 *     well-formed request is 422.
 *
 * Authentication comes before validation on purpose: a caller without a token learns
 * nothing about what the API would have accepted.
 *
 * The handler then gets a {@see ManagementRequest}; the expected refusals of the use
 * cases are turned into problem documents here, so a handler only states the success.
 */
final readonly class ManagementApiMiddleware implements MiddlewareInterface
{
    /**
     * @param CurrentHosts $tenant Whose API this is: its management origin is what a DPoP proof's `htu` starts
     *                            with, and its management host the only one the API answers on.
     */
    public function __construct(
        private ManagementContract $contract,
        private AuthenticateManagementCaller $authenticate,
        private BearerChallenger $challenger,
        private ManagementResponder $responder,
        private AuditContext $audit,
        private CurrentHosts $tenant,
    ) {
    }

    #[\Override]
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $hosts = $this->tenant->hosts();
        $elsewhere = ManagementHost::refusal($request, $hosts);
        if ($elsewhere !== null) {
            return $elsewhere;
        }
        $operation = $this->contract->operationFor($request) ?? throw new LogicException(sprintf(
            '%s %s is routed but not described in the Management API contract.',
            $request->getMethod(),
            $request->getUri()->getPath(),
        ));
        // The tenants' lifecycle exists on the system tenant's management host alone (docs/design/
        // multi-tenancy.md §6.1): on another tenant's it is no operation, whatever the caller holds.
        if (! $hosts->system && $this->contract->requiredPermission($operation)->isTheSystemTenants()) {
            return $this->responder->problem(new Problem(StatusCodeInterface::STATUS_NOT_FOUND, 'Not Found'));
        }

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
            $this->audit->actAs($caller->actor());
            $caller->require($this->contract->requiredPermission($operation));
        } catch (BearerTokenError $error) {
            return $this->challenger->refuse($error, $credentials->scheme ?? TokenScheme::Bearer);
        }

        try {
            $validated = $this->contract->validateRequest($request);
        } catch (RequestRejected $rejection) {
            return $this->responder->problem(ContractViolation::problem($rejection));
        }
        $body = $validated->body instanceof stdClass ? JsonObject::of($validated->body) : JsonObject::empty();

        try {
            return $handler->handle(new ManagementRequest($caller, $validated, $body)->attachTo($request));
        } catch (BearerTokenError $error) {
            // A scope an operation needs only for some of what it is sent (`app_metadata` on a user):
            // refused as the operation's own scope is, before anything changed.
            return $this->challenger->refuse($error, $credentials->scheme);
        } catch (MalformedParameter $refusal) {
            return $this->responder->problem(new Problem(
                StatusCodeInterface::STATUS_BAD_REQUEST,
                ContractViolation::DETAIL,
                [['parameter' => $refusal->parameter, 'detail' => $refusal->getMessage()]],
            ));
        } catch (PersonRequired $refusal) {
            // No scope would help, so no bearer challenge: a problem document saying who may.
            return $this->responder->problem(
                new Problem(StatusCodeInterface::STATUS_FORBIDDEN, $refusal->getMessage()),
            );
        } catch (UndefinedScopes $refusal) {
            return $this->responder->problem(new Problem(
                StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
                ContractViolation::REFUSED,
                [['pointer' => '/scopes', 'detail' => $refusal->getMessage()]],
            ));
        } catch (NotFound $refusal) {
            return $this->responder->problem(
                new Problem(StatusCodeInterface::STATUS_NOT_FOUND, $refusal->getMessage()),
            );
        } catch (Conflict | AlreadyExists | SystemApiProtected | BuiltInConnection $refusal) {
            return $this->responder->problem(new Problem(StatusCodeInterface::STATUS_CONFLICT, $refusal->getMessage()));
        } catch (OfferPasskeysRefused $refusal) {
            return $this->responder->problem(new Problem(
                StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
                ContractViolation::REFUSED,
                [['pointer' => '/offer_passkeys', 'detail' => $refusal->getMessage()]],
            ));
        } catch (KeySetUrlRefused $refusal) {
            return $this->responder->problem(new Problem(
                StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
                ContractViolation::REFUSED,
                [['pointer' => '/jwks_uri', 'detail' => $refusal->getMessage()]],
            ));
        } catch (RequestObjectEncryptionRefused $refusal) {
            return $this->responder->problem(new Problem(
                StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
                ContractViolation::REFUSED,
                [['pointer' => '/request_object_encryption_enc', 'detail' => $refusal->getMessage()]],
            ));
        } catch (SignedRequestObjectsRefused $refusal) {
            return $this->responder->problem(new Problem(
                StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
                ContractViolation::REFUSED,
                [['pointer' => '/require_signed_request_object', 'detail' => $refusal->getMessage()]],
            ));
        } catch (PolicyCannotBeMet $refusal) {
            // Wherever an operation takes `mfa_policy`, that is the member at fault.
            return $this->responder->problem(new Problem(
                StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY,
                ContractViolation::REFUSED,
                [['pointer' => '/mfa_policy', 'detail' => $refusal->getMessage()]],
            ));
        } catch (InvalidValue $refusal) {
            return $this->responder->problem(
                new Problem(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $refusal->getMessage()),
            );
        }
    }
}
