<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support;

use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\Ed25519;
use Jose\Component\Signature\Algorithm\SignatureAlgorithm;
use Override;

/**
 * Signs under the polymorphic `EdDSA` name, as a client that has not moved to RFC 9864's `Ed25519`
 * does: the signature is the library's `Ed25519`, only the `alg` differs. For the tests' DPoP proofs,
 * without the library's deprecated `EdDSA` class.
 */
final readonly class EdDsaSigner implements SignatureAlgorithm
{
    #[Override]
    public function name(): string
    {
        return 'EdDSA';
    }

    /** @return list<string> */
    #[Override]
    public function allowedKeyTypes(): array
    {
        return ['OKP'];
    }

    #[Override]
    public function sign(JWK $key, string $input): string
    {
        return new Ed25519()->sign($key, $input);
    }

    #[Override]
    public function verify(JWK $key, string $input, string $signature): bool
    {
        return new Ed25519()->verify($key, $input, $signature);
    }
}
