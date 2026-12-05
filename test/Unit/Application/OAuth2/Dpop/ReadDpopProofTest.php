<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Application\OAuth2\Dpop;

use Clavia\Application\Metrics\Metric;
use Clavia\Application\OAuth2\Dpop\ReadDpopProof;
use Clavia\Domain\OAuth2\Dpop\DpopAlgorithm;
use Clavia\Domain\OAuth2\Dpop\DpopProof;
use Clavia\Domain\OAuth2\Dpop\JwkThumbprint;
use Clavia\Domain\OAuth2\Dpop\ProofRequirement;
use Clavia\Domain\OAuth2\OAuth2Error;
use ClaviaTest\Support\Fake\FakeDpopProofVerifier;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\Fake\InMemoryDpopNonces;
use ClaviaTest\Support\Fake\InMemoryDpopReplayCache;
use ClaviaTest\Support\Fake\InMemoryMetrics;
use Fig\Http\Message\RequestMethodInterface;
use PHPUnit\Framework\TestCase;

/**
 * Every proof accepted is counted by the algorithm it named (docs/design/dpop.md §12.2): what tells
 * an operator whether any client still sends the deprecated `EdDSA`. A refused proof is not.
 */
final class ReadDpopProofTest extends TestCase
{
    private const string URL = 'https://auth.clavia.test/oidc/userinfo';

    public function testAnAcceptedProofIsCountedByItsAlgorithmAndARefusedOneIsNot(): void
    {
        $clock = new FrozenClock();
        $verifier = new FakeDpopProofVerifier();
        $metrics = new InMemoryMetrics();
        $read = new ReadDpopProof(
            $verifier,
            new InMemoryDpopReplayCache($clock),
            new InMemoryDpopNonces($clock),
            $clock,
            60,
            $metrics,
        );
        $requirement = new ProofRequirement(RequestMethodInterface::METHOD_GET, self::URL);
        foreach (['ed' => DpopAlgorithm::Ed25519, 'old' => DpopAlgorithm::EdDSA] as $jti => $algorithm) {
            $verifier->knows($jti, new DpopProof(
                JwkThumbprint::fromString(str_repeat('a', 43)),
                $algorithm,
                RequestMethodInterface::METHOD_GET,
                self::URL,
                $clock->now(),
                $jti,
            ));
            self::assertNotNull($read([$jti], $requirement, false));
        }

        try {
            $read(['ed'], $requirement, false);
            self::fail('A replayed proof was accepted.');
        } catch (OAuth2Error) {
        }

        self::assertSame(1.0, $metrics->valueOf(Metric::DpopProofs, ['algorithm' => 'Ed25519']));
        self::assertSame(1.0, $metrics->valueOf(Metric::DpopProofs, ['algorithm' => 'EdDSA']));
    }
}
