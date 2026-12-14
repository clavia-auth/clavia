<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Adapter\Primary\Cli\RunJobsCommand;
use Clavia\Adapter\Secondary\Crypto\Pbkdf2PasswordHasher;
use Clavia\Application\Port\MailOutbox;
use Clavia\Domain\Connection\ConnectionName;
use Clavia\Domain\Identity\UserRepository;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\Fake\FrozenClock;
use ClaviaTest\Support\LoginFixtures;
use ClaviaTest\Support\MachineFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Symfony\Component\Console\Tester\CommandTester;

/**
 * `password_changed_at` on a user (#416): when the account's password was last set, by whichever way
 * it was set, and left alone when the same password is only hashed again at sign-in.
 */
final class ManagementPasswordChangedAtTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use LoginFixtures;
    use MachineFixtures;
    use ManagementFixtures;

    private const string EMAIL = 'grace@clavia.dev';

    private const string PASSWORD = 'correct horse battery';

    private FrozenClock $clock;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $this->clock = $this->freezeClock('2026-03-01T09:00:00Z');
    }

    public function testAnOperatorsPasswordIsDatedAndOtherChangesLeaveTheDate(): void
    {
        $this->adminToken();

        $created = $this->api(
            RequestMethodInterface::METHOD_POST,
            '/api/v1/users',
            ['email' => self::EMAIL, 'password' => self::PASSWORD],
        );

        self::assertSame(StatusCodeInterface::STATUS_CREATED, $created->getStatusCode(), (string) $created->getBody());
        $user = self::document($created);
        self::assertSame('2026-03-01T09:00:00Z', $user['password_changed_at']);
        self::assertIsString($user['id']);

        $this->clock->advance(300);
        $renamed = $this->patch($user['id'], ['name' => 'Grace Hopper']);
        self::assertSame('2026-03-01T09:00:00Z', $renamed['password_changed_at'], 'A profile change is not one.');
        self::assertSame('2026-03-01T09:05:00Z', $renamed['updated_at']);

        $this->clock->advance(300);
        $changed = $this->patch($user['id'], ['password' => 'another good password']);
        self::assertSame('2026-03-01T09:10:00Z', $changed['password_changed_at']);
        self::assertSame(
            '2026-03-01T09:10:00Z',
            self::document($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/users/' . $user['id']))
                ['password_changed_at'],
        );
    }

    public function testAnAccountWithoutAPasswordHasNoDateUntilItsLinkSetsOne(): void
    {
        $this->adminToken();
        $created = self::document($this->api(RequestMethodInterface::METHOD_POST, '/api/v1/users', [
            'email' => self::EMAIL,
        ]));
        self::assertNull($created['password_changed_at']);
        self::assertIsString($created['id']);

        $this->api(RequestMethodInterface::METHOD_POST, '/api/v1/users/' . $created['id'] . '/password-reset');
        $this->clock->advance(600);
        $link = $this->linkInLastMail();
        $form = $this->get($link);
        $chosen = $this->post('/auth/password/reset', [
            'token' => self::tokenOf($link),
            'password' => self::PASSWORD,
            'csrf_token' => self::csrfTokenFrom($form),
        ]);
        self::assertSame(StatusCodeInterface::STATUS_OK, $chosen->getStatusCode(), (string) $chosen->getBody());

        self::assertSame(
            '2026-03-01T09:10:00Z',
            self::document($this->api(RequestMethodInterface::METHOD_GET, '/api/v1/users/' . $created['id']))
                ['password_changed_at'],
        );
    }

    public function testAnImportedHashIsDatedByTheImportAndARehashAtSignInLeavesIt(): void
    {
        $this->adminToken();
        // A hash at another count than this server's: signing in hashes the password again.
        $imported = new Pbkdf2PasswordHasher(2_000)->hash(self::PASSWORD);
        $queued = $this->api(
            RequestMethodInterface::METHOD_POST,
            '/api/v1/jobs/users-imports',
            headers: ['Content-Type' => 'application/x-ndjson'],
            rawBody: json_encode(['email' => self::EMAIL, 'password_hash' => $imported], JSON_THROW_ON_ERROR) . "\n",
        );
        self::assertSame(StatusCodeInterface::STATUS_ACCEPTED, $queued->getStatusCode(), (string) $queued->getBody());

        $this->clock->advance(60);
        new CommandTester($this->container()->get(RunJobsCommand::class))->execute([]);

        $users = $this->container()->get(UserRepository::class);
        $user = $users->findByEmail(ConnectionName::defaultPool(), self::EMAIL);
        self::assertNotNull($user);
        $path = '/api/v1/users/' . $user->id->toString();
        self::assertSame(
            '2026-03-01T09:01:00Z',
            self::document($this->api(RequestMethodInterface::METHOD_GET, $path))['password_changed_at'],
            'The import\'s own time.',
        );

        $this->clock->advance(600);
        $signedIn = $this->post('/auth/login', [
            'email' => self::EMAIL,
            'password' => self::PASSWORD,
            'csrf_token' => self::csrfTokenFrom($this->get('/auth/login')),
            'state' => '',
        ]);
        self::assertSame(StatusCodeInterface::STATUS_SEE_OTHER, $signedIn->getStatusCode());

        $rehashed = $users->find($user->id)?->passwordHash();
        self::assertNotSame($imported, $rehashed, 'Hashed again at this server\'s count.');
        self::assertSame(
            '2026-03-01T09:01:00Z',
            self::document($this->api(RequestMethodInterface::METHOD_GET, $path))['password_changed_at'],
            'The password itself did not change.',
        );
    }

    /**
     * @param array<string, mixed> $changes
     *
     * @return array<array-key, mixed>
     */
    private function patch(string $id, array $changes): array
    {
        $response = $this->api(RequestMethodInterface::METHOD_PATCH, '/api/v1/users/' . $id, $changes);
        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode(), (string) $response->getBody());

        return self::document($response);
    }

    /** The link's path and query, as the browser would request it from this server. */
    private function linkInLastMail(): string
    {
        $mail = $this->container()->get(MailOutbox::class)->recent(1)[0] ?? null;
        self::assertNotNull($mail, 'Nothing was sent.');
        self::assertSame(1, preg_match('#https://[^/\s]+(/auth/[a-z/-]+\?token=[A-Za-z0-9_-]+)#', $mail->text, $match));

        return $match[1];
    }

    private static function tokenOf(string $link): string
    {
        parse_str((string) parse_url($link, PHP_URL_QUERY), $query);
        $token = $query['token'] ?? null;
        self::assertIsString($token);

        return $token;
    }
}
