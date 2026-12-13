<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Unit\Adapter\Secondary\Http;

use Clavia\Adapter\Secondary\Http\BoundedBody;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\Response\TextResponse;
use Laminas\Diactoros\Stream;
use PHPUnit\Framework\TestCase;

/**
 * A response body read up to a bound (#390): refused unread when declared longer, read no further than the
 * bound otherwise.
 */
final class BoundedBodyTest extends TestCase
{
    public function testABodyWithinTheBoundIsReadWhole(): void
    {
        self::assertSame('{"keys":[]}', BoundedBody::read(new TextResponse('{"keys":[]}'), 64));
        self::assertSame(str_repeat('a', 64), BoundedBody::read(new TextResponse(str_repeat('a', 64)), 64));
    }

    public function testABodyLongerThanTheBoundIsRefused(): void
    {
        self::assertNull(BoundedBody::read(new TextResponse(str_repeat('a', 65)), 64));
    }

    /** A declared length over the bound: nothing of the body is read. */
    public function testADeclaredLengthOverTheBoundIsRefusedUnread(): void
    {
        $stream = new class ('php://memory', 'w+b') extends Stream {
            public int $reads = 0;

            #[\Override]
            public function read(int $length): string
            {
                $this->reads++;

                return parent::read($length);
            }
        };

        self::assertNull(BoundedBody::read(new Response($stream, 200, ['Content-Length' => '65']), 64));
        self::assertSame(0, $stream->reads, 'Never read.');
        self::assertNull($stream->detach(), 'Closed.');
    }

    /** A body far larger than the bound is read only a chunk past it, then dropped. */
    public function testALargeUndeclaredBodyIsReadNoFurtherThanTheBound(): void
    {
        $stream = new Stream('php://temp', 'w+b');
        $stream->write(str_repeat('a', 1_048_576));
        $stream->rewind();

        self::assertNull(BoundedBody::read(new Response($stream), 1024));
    }
}
