<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Support\Fake;

use Clavia\Application\Port\RequestObjectDecrypter;
use Clavia\Domain\OAuth2\RequestObject\ContentEncryption;
use Clavia\Domain\OAuth2\RequestObject\EncryptionAlgorithm;
use Clavia\Domain\OAuth2\RequestObject\RequestObjectRefusal;

/**
 * A {@see RequestObjectDecrypter} that answers what it is told, for the use cases' tests: the JOSE work is the
 * adapter's, held to its contract on real JWEs (`RequestObjectDecrypterContract`). It records what it was asked to
 * open, so a test can see the throttle stop a JWE before any key is used.
 */
final class FakeRequestObjectDecrypter implements RequestObjectDecrypter
{
    /** @var list<string> */
    public array $opened = [];

    /** @var list<EncryptionAlgorithm> What it was last allowed. */
    public array $algorithms = [];

    /** @var list<ContentEncryption> What it was last allowed. */
    public array $encryptions = [];

    public function __construct(private string|RequestObjectRefusal $answer)
    {
    }

    #[\Override]
    public function decrypt(string $jwe, array $algorithms, array $encryptions): string|RequestObjectRefusal
    {
        $this->opened[] = $jwe;
        $this->algorithms = $algorithms;
        $this->encryptions = $encryptions;

        return $this->answer;
    }
}
