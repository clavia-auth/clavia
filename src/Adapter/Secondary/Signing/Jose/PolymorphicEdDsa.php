<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Signing\Jose;

use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\Ed25519;
use Jose\Component\Signature\Algorithm\SignatureAlgorithm;
use LogicException;
use Override;

/**
 * The polymorphic `EdDSA` name, for verifying only (docs/design/dpop.md §12.4).
 *
 * RFC 9864 §4.1.2 deprecates `EdDSA` for the fully specified `Ed25519`, and `web-token/jwt-library`
 * 4.3 deprecates its `EdDSA` class, to go in 5.0. Clavia accepts `EdDSA` proofs from an Ed25519 key
 * until it decides otherwise (§12.2), so the name stays here, over the library's `Ed25519`: the
 * signature is the same, only the `alg` differs (RFC 9864 §5). The end of `EdDSA` is then Clavia's
 * decision, not the library's.
 *
 * It verifies and never signs: nothing here signs with `EdDSA`.
 */
final readonly class PolymorphicEdDsa implements SignatureAlgorithm
{
    private Ed25519 $ed25519;

    public function __construct()
    {
        $this->ed25519 = new Ed25519();
    }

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
        throw new LogicException('EdDSA is accepted for verifying only.');
    }

    #[Override]
    public function verify(JWK $key, #[\SensitiveParameter] string $input, string $signature): bool
    {
        // Ed25519 checks the key itself: an OKP key on the Ed25519 curve, as RFC 8037 §3.1 asks.
        return $this->ed25519->verify($key, $input, $signature);
    }
}
