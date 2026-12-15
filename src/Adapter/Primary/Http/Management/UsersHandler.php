<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Management;

use Clavia\Application\Management\Users\CreateUser;
use Clavia\Application\Management\Users\NewUser;
use Clavia\Application\Management\Users\ReadUsers;
use Clavia\Domain\Identity\UserId;
use Clavia\Domain\Identity\UserQuery;
use Clavia\Domain\Shared\InvalidValue;
use Fig\Http\Message\RequestMethodInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * `/api/v1/users`: `GET` lists users (`listUsers`), searched by `q`, filtered by when they were created
 * (`created_since`, `created_until`) and to those `ids` names; `POST` creates one (`createUser`).
 */
final readonly class UsersHandler implements RequestHandlerInterface
{
    public function __construct(
        private ReadUsers $read,
        private CreateUser $create,
        private ManagementResponder $responder,
    ) {
    }

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $management = ManagementRequest::of($request);

        return match ($request->getMethod()) {
            RequestMethodInterface::METHOD_GET => $this->responder->json(ManagementViews::page(
                $this->read->page(Paging::fromRequest($management), self::query($management)),
                ManagementViews::user(...),
            )),
            RequestMethodInterface::METHOD_POST => $this->create($management->body),
            default => throw new LogicException('Routed with a method the handler does not serve.'),
        };
    }

    /**
     * The accounts created from `created_since` (included) to `created_until` (excluded), read as the
     * audit trail's `since` and `until` are.
     *
     * @throws MalformedParameter A date PHP cannot read: 400.
     * @throws InvalidValue When the period ends before it starts: a rule, 422.
     */
    private static function query(ManagementRequest $request): UserQuery
    {
        return new UserQuery(
            $request->instant('created_since'),
            $request->instant('created_until'),
            Paging::ids($request, UserId::fromString(...)),
        );
    }

    private function create(JsonObject $body): ResponseInterface
    {
        $user = ($this->create)(new NewUser(
            $body->string('email') ?? throw new LogicException("The contract requires 'email'."),
            $body->string('password'),
            $body->bool('email_verified') ?? false,
            $body->bool('is_active') ?? true,
            UserFields::profile($body),
            $body->string('connection'),
        ));

        return $this->responder->created(ManagementViews::user($user), '/api/v1/users/' . $user->user->id->value);
    }
}
