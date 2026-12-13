<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Secondary\Http;

use Clavia\Application\Port\ClientKeySets;
use Clavia\Domain\Client\ClientJwks;
use Clavia\Domain\Client\JwksUri;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\InvalidValue;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Log\LoggerInterface;

/**
 * {@see ClientKeySets} over HTTPS (docs/design/signed-authorization-requests.md §5.5), as OpenID Connect
 * discovery and SAML metadata are read: the URL held to the {@see OutboundUrlPolicy} first (the client then
 * connects to the addresses it checked), no redirect followed, a 200 only, at most {@see MAX_BYTES} read,
 * and the document held to {@see ClientJwks}'s rules. The client it is given streams, so the bound holds on
 * the wire: a `Content-Length` over it is refused unread, and a body without one is read no further.
 *
 * Fetches are bounded per URL, once in each window of {@see ClientKeySets::MIN_SECONDS_BETWEEN_FETCHES} on
 * this server's clock, whoever asks: a URL several clients share is not read more often for it. A set read is fresh for
 * {@see ClientKeySets::CACHE_SECONDS}, and kept {@see KEEP_SECONDS} as the last good one, so a client whose
 * URL fails for a while still signs in with the keys it published before. Failures are logged by host and
 * reason, never with what was served.
 */
final readonly class HttpClientKeySets implements ClientKeySets
{
    /** RFC 7591 leaves the size to the server: far beyond ten keys, small enough to read at once. */
    public const int MAX_BYTES = 65536;

    /** How long the last good set is kept to fall back on. */
    public const int KEEP_SECONDS = 604800;

    public function __construct(
        private ClientInterface $client,
        private RequestFactoryInterface $requests,
        private OutboundUrlPolicy $outbound,
        private ClientKeyCache $cache,
        private Clock $clock,
        private LoggerInterface $logger,
    ) {
    }

    #[\Override]
    public function current(JwksUri $uri): ?ClientJwks
    {
        $cached = $this->cache->read($uri->uri->value);
        $now = $this->clock->now()->getTimestamp();
        if ($cached !== null && $now - $cached['fetchedAt'] < self::CACHE_SECONDS) {
            return self::parsed($cached['document']);
        }

        return $this->refreshed($uri) ?? ($cached === null ? null : self::parsed($cached['document']));
    }

    #[\Override]
    public function refreshed(JwksUri $uri): ?ClientJwks
    {
        $now = $this->clock->now()->getTimestamp();
        if (! $this->cache->claimFetch($uri->uri->value, $now, self::MIN_SECONDS_BETWEEN_FETCHES)) {
            return null;
        }

        try {
            $document = $this->fetch($uri);
            $keys = ClientJwks::fromJson($document);
        } catch (InvalidValue | OutboundUrlRefused $refused) {
            $this->logger->warning('The key set a client publishes at {host} could not be read: {reason}', [
                'host' => $uri->uri->host(),
                'reason' => $refused->getMessage(),
            ]);

            return null;
        }
        $this->cache->write($uri->uri->value, $keys->toJson(), $now, self::KEEP_SECONDS);

        return $keys;
    }

    /**
     * @throws OutboundUrlRefused When the policy refuses the URL.
     * @throws InvalidValue       When it cannot be read: unreachable, another status, too large.
     */
    private function fetch(JwksUri $uri): string
    {
        $this->outbound->check($uri->uri->value, 'key set URL (jwks_uri)');
        try {
            $response = $this->client->sendRequest(
                $this->requests->createRequest(RequestMethodInterface::METHOD_GET, $uri->uri->value)
                    ->withHeader('Accept', 'application/jwk-set+json, application/json;q=0.9')
                    ->withHeader('User-Agent', 'Clavia'),
            );
        } catch (ClientExceptionInterface $failure) {
            throw new InvalidValue(sprintf('it could not be reached (%s).', $failure::class));
        }
        if ($response->getStatusCode() !== StatusCodeInterface::STATUS_OK) {
            throw new InvalidValue(sprintf('it answered %d.', $response->getStatusCode()));
        }
        $length = $response->getHeaderLine('Content-Length');
        if (ctype_digit($length) && (int) $length > self::MAX_BYTES) {
            $response->getBody()->close();
            throw new InvalidValue(sprintf('it served over %d bytes.', self::MAX_BYTES));
        }

        // The client streams (`BoundedDownloadHttpClientFactory`): reading stops at the bound, and so does
        // the download.
        $body = $response->getBody();
        $document = '';
        while (! $body->eof() && strlen($document) <= self::MAX_BYTES) {
            $chunk = $body->read(16_384);
            if ($chunk === '') {
                break;
            }
            $document .= $chunk;
        }
        $body->close();
        if (strlen($document) > self::MAX_BYTES) {
            throw new InvalidValue(sprintf('it served over %d bytes.', self::MAX_BYTES));
        }

        return $document;
    }

    /** A cached document as keys; null when it no longer reads as a key set. */
    private static function parsed(string $document): ?ClientJwks
    {
        try {
            return ClientJwks::fromJson($document);
        } catch (InvalidValue) {
            return null;
        }
    }
}
