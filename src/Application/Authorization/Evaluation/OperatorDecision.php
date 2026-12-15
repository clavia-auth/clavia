<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Authorization\Evaluation;

use Clavia\Domain\Authorization\AuthorizationModelId;

/**
 * A decision an operator tried (docs/design/fine-grained-authorization.md §5.6), and the version of the
 * API's model it was asked against: the one in force when the question was read, which both checked the
 * question and answered it. An operator saving a model meanwhile changes the model in force, never the
 * version this decision names, so the answer is never shown beside a model that did not give it.
 */
final readonly class OperatorDecision
{
    public function __construct(
        public Decision $decision,
        public AuthorizationModelId $model,
    ) {
    }
}
