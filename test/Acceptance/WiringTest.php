<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Application\Port\WebhookSender;
use Clavia\Adapter\Secondary\Http\HttpWebhookSender;
use Clavia\Adapter\Secondary\Authorization\NoDecisionEngine;
use Clavia\Adapter\Secondary\Authorization\OpenFgaDecisionEngine;
use Clavia\Application\Metrics\CountingMailer;
use Clavia\Adapter\Secondary\Mail\MailTransport;
use Clavia\Adapter\Secondary\Mail\NoMailer;
use Clavia\Adapter\Secondary\Mail\OutboxMailer;
use Clavia\Adapter\Secondary\Mail\RenderedMailer;
use Clavia\Adapter\Secondary\Mail\SmtpMailer;
use Clavia\Adapter\Secondary\Persistence\PhpDb\Database;
use Clavia\Application\Port\DecisionEngine;
use Clavia\Application\Port\IdentityProviders;
use Clavia\Application\Port\Mailer;
use Clavia\Application\Port\PasswordHasher;
use Clavia\Application\Port\SchemaMigrator;
use Clavia\Application\Port\SecretCipher;
use Clavia\Application\Port\TransactionManager;
use Clavia\Bootstrap\ConfigProvider;
use Clavia\Bootstrap\Container\HttpClientFactory;
use Clavia\Domain\Connection\Connection;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Connection\ConnectionStrategy;
use Clavia\Domain\Oidc\SigningAlgorithm;
use Clavia\Domain\Shared\Clock;
use Clavia\Domain\Shared\RandomSource;
use ClaviaTest\Support\AcceptanceTestCase;
use DateTimeImmutable;
use Fig\Http\Message\StatusCodeInterface;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\CurlHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\RequestOptions;
use Laminas\ServiceManager\Exception\ServiceNotCreatedException;
use Psr\Http\Client\ClientInterface;
use Symfony\Component\Console\Application as ConsoleApplication;

/**
 * The composition root, exercised: every service it declares can be built, and the
 * ports resolve to adapters that work against the real storage.
 */
final class WiringTest extends AcceptanceTestCase
{
    public function testEveryDeclaredServiceCanBeBuilt(): void
    {
        $dependencies = new ConfigProvider()()['dependencies'];
        $services = array_keys($dependencies['factories'] + $dependencies['invokables']);

        foreach ($services as $service) {
            self::assertIsObject($this->container()->get($service), $service);
        }
    }

    public function testEveryConsoleCommandIsRegisteredUnderItsOwnName(): void
    {
        /** @var ConsoleApplication $console */
        $console = $this->container()->get(ConsoleApplication::class);

        foreach (ConfigProvider::CONSOLE_COMMANDS as $name => $service) {
            self::assertTrue($console->has($name), $name);
            self::assertInstanceOf($service, $console->get($name));
            self::assertSame($name, $console->get($name)->getName());
        }
    }

    public function testTheMailerIsTheOneTheBackendNames(): void
    {
        self::assertInstanceOf(OutboxMailer::class, $this->backend(), 'console');

        $this->boot(['CLAVIA_EMAIL_BACKEND' => 'none']);
        self::assertInstanceOf(NoMailer::class, $this->backend());

        // Built without connecting: the server is only reached when a message goes out.
        $this->boot(['CLAVIA_EMAIL_BACKEND' => 'smtp', 'CLAVIA_SMTP_HOST' => 'smtp.invalid']);
        self::assertInstanceOf(SmtpMailer::class, $this->backend());
    }

    /**
     * The backend behind the mailer, which counts what it sends (#23) and words it in the mail's
     * language first (#184).
     */
    private function backend(): MailTransport
    {
        $mailer = $this->container()->get(Mailer::class);
        self::assertInstanceOf(CountingMailer::class, $mailer);
        self::assertInstanceOf(RenderedMailer::class, $mailer->mailer);

        return $mailer->mailer->transport;
    }

    public function testTheDecisionEngineIsOpenFgaOnlyOnceItsUrlIsSet(): void
    {
        self::assertInstanceOf(NoDecisionEngine::class, $this->container()->get(DecisionEngine::class));

        // Built without reaching it: OpenFGA is called when a question is asked.
        $this->boot(['CLAVIA_FGA_URL' => 'http://openfga.invalid:8080', 'CLAVIA_FGA_API_KEY' => str_repeat('k', 16)]);
        self::assertInstanceOf(OpenFgaDecisionEngine::class, $this->container()->get(DecisionEngine::class));
    }

    public function testASigningAlgorithmNoKeyCanProduceIsRefused(): void
    {
        $this->boot(['CLAVIA_SIGNING_ALGORITHM' => 'HS256']);

        $this->expectException(ServiceNotCreatedException::class);

        $this->container()->get(SigningAlgorithm::class);
    }

    public function testTheDatabaseOfTheContainerIsTheTestDatabase(): void
    {
        /** @var Database $database */
        $database = $this->container()->get(Database::class);

        self::assertSame('clavia_test', $database->fetchValue('SELECT current_database()'));
    }

    public function testATransactionOpenedThroughThePortIsARealOne(): void
    {
        /** @var TransactionManager $transactions */
        $transactions = $this->container()->get(TransactionManager::class);
        /** @var Database $database */
        $database = $this->container()->get(Database::class);

        $inside = $transactions->transactional(static fn (): bool => $database->inTransaction());

        self::assertTrue($inside);
        self::assertFalse($database->inTransaction());
    }

    public function testThePortsResolveToWorkingAdapters(): void
    {
        $container = $this->container();
        /** @var PasswordHasher $hasher */
        $hasher = $container->get(PasswordHasher::class);
        /** @var SecretCipher $cipher */
        $cipher = $container->get(SecretCipher::class);
        /** @var Clock $clock */
        $clock = $container->get(Clock::class);
        /** @var RandomSource $random */
        $random = $container->get(RandomSource::class);
        /** @var SchemaMigrator $migrator */
        $migrator = $container->get(SchemaMigrator::class);

        self::assertTrue($hasher->verify('pw', $hasher->hash('pw')));
        self::assertSame('seed', $cipher->decrypt($cipher->encrypt('seed', 'ctx'), 'ctx'));
        self::assertSame('UTC', $clock->now()->getTimezone()->getName());
        self::assertSame(16, strlen($random->bytes(16)));
        // The suite migrated the test database from migrations/: nothing is left pending.
        self::assertSame([], $migrator->migrate());
    }

    public function testOutboundHttpIsABoundedGuzzleClientThatFollowsNoRedirect(): void
    {
        $client = $this->container()->get(ClientInterface::class);

        self::assertInstanceOf(Client::class, $client);
        self::assertSame(HttpClientFactory::TIMEOUT, $client->getConfig(RequestOptions::TIMEOUT));
        self::assertSame(HttpClientFactory::CONNECT_TIMEOUT, $client->getConfig(RequestOptions::CONNECT_TIMEOUT));
        self::assertFalse($client->getConfig(RequestOptions::ALLOW_REDIRECTS));
        self::assertPinnedAndBounded($client);
    }

    /** The webhook sender's own client is held to the same: pinned, cURL, bounded. */
    public function testTheWebhookSendersClientIsPinnedAndBoundedToo(): void
    {
        $sender = $this->container()->get(WebhookSender::class);
        self::assertInstanceOf(HttpWebhookSender::class, $sender);
        $client = (new \ReflectionProperty(HttpWebhookSender::class, 'http'))->getValue($sender);

        self::assertInstanceOf(Client::class, $client);
        self::assertPinnedAndBounded($client);
    }

    /**
     * Pinning is cURL's (`CURLOPT_RESOLVE`): the transport is named cURL, and nothing streams, since Guzzle
     * would hand a streaming request to its PHP-stream handler, which ignores the pinning and resolves the
     * name again (#390). What cURL downloads is bounded instead.
     */
    private static function assertPinnedAndBounded(Client $client): void
    {
        self::assertNotTrue($client->getConfig(RequestOptions::STREAM));
        self::assertFalse($client->getConfig(RequestOptions::DECODE_CONTENT), 'A compressed bomb is never expanded.');
        $stack = $client->getConfig('handler');
        self::assertInstanceOf(HandlerStack::class, $stack);
        // The transport the stack ends in, and the middleware before it, as Guzzle keeps them.
        $handler = (new \ReflectionProperty(HandlerStack::class, 'handler'))->getValue($stack);
        self::assertInstanceOf(CurlHandler::class, $handler, 'cURL, named: never chosen, never a stream handler.');
        /** @var list<array{0: callable, 1: string|null}> $middleware */
        $middleware = (new \ReflectionProperty(HandlerStack::class, 'stack'))->getValue($stack);
        self::assertContains('pin-checked-addresses', array_column($middleware, 1));
        /** @var mixed $progress */
        $progress = $client->getConfig(RequestOptions::PROGRESS);
        self::assertIsCallable($progress);
        // The transfer is aborted once the declared or downloaded size passes the bound.
        self::assertTrue($progress(HttpClientFactory::MAX_DOWNLOAD_BYTES + 1, 0));
        self::assertTrue($progress(0, HttpClientFactory::MAX_DOWNLOAD_BYTES + 1));
        self::assertFalse($progress(0, 1024));
    }

    public function testAProviderIsOfferedOnlyWithBothHalvesOfItsCredentials(): void
    {
        $this->boot([
            'CLAVIA_GOOGLE_CLIENT_ID' => 'id',
            'CLAVIA_GOOGLE_CLIENT_SECRET' => 'secret',
            'CLAVIA_GITHUB_CLIENT_ID' => 'id',
        ]);

        /** @var IdentityProviders $providers */
        $providers = $this->container()->get(IdentityProviders::class);

        self::assertSame('google', $providers->for(self::social('google'))?->name()->value);
        self::assertNull($providers->for(self::social('github')));
    }

    public function testHealthzNeedsNeitherPostgresNorRedis(): void
    {
        $this->boot([
            'CLAVIA_DATABASE_URL' => 'postgresql://nobody@127.0.0.1:1/nothing_test?connect_timeout=1',
            'CLAVIA_REDIS_URL' => 'redis://127.0.0.1:1/1',
        ]);

        self::assertSame(StatusCodeInterface::STATUS_OK, $this->get('/healthz')->getStatusCode());
    }

    private static function social(string $name): Connection
    {
        return Connection::reconstitute(
            ConnectionName::fromString($name),
            ucfirst($name),
            ConnectionStrategy::Social,
            true,
            false,
            null,
            new DateTimeImmutable('2026-01-01T00:00:00Z'),
        );
    }
}
