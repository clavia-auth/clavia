<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Application\Management\Clients;

use Clavia\Application\Port\OutboundUrls;
use Clavia\Domain\Client\JwksUri;
use Clavia\Domain\Shared\InvalidValue;

/**
 * A `jwks_uri` as an operator registers it (RFC 7591 §2; docs/design/signed-authorization-requests.md §5.1):
 * an https URL without a fragment, and one this server may fetch, not at itself or its internal network.
 * Refused at registration, so the operator hears about it then rather than from a refused sign-in; the
 * fetch asks the policy again, since what a name resolves to can change.
 */
final readonly class KeySetUrlRegistration
{
    public function __construct(private OutboundUrls $outbound)
    {
    }

    /**
     * @param string|null $uri Null for none.
     *
     * @throws KeySetUrlRefused
     */
    public function of(?string $uri): ?JwksUri
    {
        if ($uri === null) {
            return null;
        }

        try {
            $jwksUri = JwksUri::fromString($uri);
        } catch (InvalidValue $refused) {
            throw new KeySetUrlRefused($refused->getMessage());
        }
        $refusal = $this->outbound->refusal($jwksUri->uri->value, 'key set URL (jwks_uri)');
        if ($refusal !== null) {
            throw new KeySetUrlRefused($refusal);
        }

        return $jwksUri;
    }
}
