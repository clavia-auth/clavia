<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace ClaviaTest\Acceptance;

use Clavia\Application\Management\Provisioning\RegisterAuthorizationApi;
use Clavia\Application\Port\DecisionEngine;
use Clavia\Application\Port\DecisionEngineFailed;
use Clavia\Domain\Authorization\Condition;
use Clavia\Domain\Authorization\ObjectRef;
use Clavia\Domain\Authorization\Relation;
use Clavia\Domain\Authorization\StoreId;
use Clavia\Domain\Authorization\SubjectRef;
use Clavia\Domain\Authorization\Tuple;
use Clavia\Domain\ResourceServer\ResourceServer;
use Clavia\Domain\ResourceServer\ResourceServerRepository;
use ClaviaTest\Support\AcceptanceTestCase;
use ClaviaTest\Support\AuthorizationApiFixtures;
use ClaviaTest\Support\ManagementFixtures;
use ClaviaTest\Support\OAuth2Fixtures;
use ClaviaTest\Support\TestEnvironment;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;

/**
 * Organisations in fine-grained authorization (#514, docs/design/multi-tenancy-organisations.md §2), decided by a real
 * OpenFGA: Clavia writes who belongs to an organisation, `organization:<id>#member@user:<id>`, as members join and
 * leave through the Management API, and tells the engine a person's organisations (`clavia.subject.organizations`);
 * the model says what belonging means. Skipped when `CLAVIA_TEST_FGA_URL` names no OpenFGA.
 */
final class OrganizationsInFineGrainedAuthorizationTest extends AcceptanceTestCase
{
    use OAuth2Fixtures;
    use ManagementFixtures;
    use AuthorizationApiFixtures;

    /** A document its customer organisation's members view, or a person whose organisations include its customer. */
    private const string MODEL = <<<'JSON'
        {"schema_version": "1.1", "type_definitions": [
          {"type": "user"},
          {"type": "organization", "relations": {"member": {"this": {}}},
           "metadata": {"relations": {"member": {"directly_related_user_types": [{"type": "user"}]}}}},
          {"type": "document", "relations": {"viewer": {"this": {}}},
           "metadata": {"relations": {"viewer": {"directly_related_user_types": [
             {"type": "organization", "relation": "member"},
             {"type": "user", "condition": "customer"}
           ]}}}}
        ],
        "conditions": {
          "customer": {"name": "customer",
            "expression": "customer in clavia.subject.organizations",
            "parameters": {"clavia": {"type_name": "TYPE_NAME_MAP",
              "generic_types": [{"type_name": "TYPE_NAME_ANY"}]},
                           "customer": {"type_name": "TYPE_NAME_STRING"}}}
        }}
        JSON;

    private const string ORGANIZATIONS = '/api/v1/organizations';

    /** @var list<StoreId> */
    private array $stores = [];

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        $url = TestEnvironment::fgaUrl();
        if ($url === null) {
            self::markTestSkipped('CLAVIA_TEST_FGA_URL names no OpenFGA to decide with.');
        }
        $this->boot(['CLAVIA_FGA_URL' => $url, 'CLAVIA_FGA_API_KEY' => TestEnvironment::fgaApiKey()]);
        $this->inSystemTenant($this->container()->get(RegisterAuthorizationApi::class));
    }

    #[\Override]
    protected function tearDown(): void
    {
        foreach ($this->stores as $store) {
            try {
                $this->decisionEngine()->deleteStore($store);
            } catch (DecisionEngineFailed) {
                // Gone already.
            }
        }
        parent::tearDown();
    }

    #[\Override]
    protected function decisionEngine(): DecisionEngine
    {
        return $this->container()->get(DecisionEngine::class);
    }

    /** The members Clavia writes decide, as people join and leave, and once the organisation is gone. */
    public function testAModelReadingMembershipDecidesWithIt(): void
    {
        $api = $this->documentsApi();
        $token = $this->tokenSpeakingFor($api, 'docs-backend', 'evaluate:access');
        $ada = $this->user()->id->value;
        $this->adminToken();
        $initech = $this->anOrganization('initech');
        $this->relate($api, 'document:q3', 'organization:' . $initech . '#member');
        self::assertFalse($this->decision($token, $ada), 'Not a member yet.');

        $this->members(RequestMethodInterface::METHOD_POST, $initech, $ada);
        self::assertTrue($this->decision($token, $ada), 'Written once the member was added.');
        self::assertSame(
            ['organization:' . $initech . '#member@user:' . $ada],
            $this->membershipsIn($api, $initech),
        );

        $this->members(RequestMethodInterface::METHOD_DELETE, $initech, $ada);
        self::assertFalse($this->decision($token, $ada), 'Taken away once they left.');

        $this->members(RequestMethodInterface::METHOD_POST, $initech, $ada);
        self::assertSame(StatusCodeInterface::STATUS_NO_CONTENT, $this->api(
            RequestMethodInterface::METHOD_DELETE,
            self::ORGANIZATIONS . '/' . $initech,
        )->getStatusCode());
        self::assertFalse($this->decision($token, $ada), 'Nobody is a member of an organisation that is gone.');
        self::assertSame([], $this->membershipsIn($api, $initech));
    }

    /** `clavia.subject.organizations`: the person's organisations, by id, for a condition to read. */
    public function testAConditionReadsThePersonsOrganizations(): void
    {
        $api = $this->documentsApi();
        $token = $this->tokenSpeakingFor($api, 'docs-backend', 'evaluate:access');
        $ada = $this->user()->id->value;
        $this->adminToken();
        $initech = $this->anOrganization('initech');
        $this->relate($api, 'document:q3', 'user:' . $ada, Condition::of('customer', ['customer' => $initech]));
        self::assertFalse($this->decision($token, $ada));

        $this->members(RequestMethodInterface::METHOD_POST, $initech, $ada);

        self::assertTrue($this->decision($token, $ada));
    }

    /** An API never writes a membership: the type is Clavia's. */
    public function testAnApiWritesNoMembership(): void
    {
        $api = $this->documentsApi();
        $token = $this->tokenSpeakingFor($api, 'docs-backend', 'write:relationships');
        $this->adminToken();
        $initech = $this->anOrganization('initech');

        $body = json_encode([
            'writes' => [[
                'resource' => ['type' => 'organization', 'id' => $initech],
                'relation' => 'member',
                'subject' => ['type' => 'user', 'id' => $this->user()->id->value],
            ]],
        ], JSON_THROW_ON_ERROR);
        $response = $this->sendAccess(RequestMethodInterface::METHOD_POST, '/access/v1/relationships', $token, $body);

        self::assertSame(StatusCodeInterface::STATUS_UNPROCESSABLE_ENTITY, $response->getStatusCode());
        self::assertSame([], $this->membershipsIn($api, $initech));
    }

    private function documentsApi(): ResourceServer
    {
        $api = $this->apiWithAuthorization('https://documents.test/api/', self::MODEL);
        $this->stores[] = $this->storeOf($api);

        return $api;
    }

    private function anOrganization(string $name): string
    {
        $created = self::document(
            $this->api(RequestMethodInterface::METHOD_POST, self::ORGANIZATIONS, ['name' => $name]),
        );
        self::assertIsString($created['id']);

        return $created['id'];
    }

    /** Add (POST) or take out (DELETE) a member, through the Management API: the feed sends after the response. */
    private function members(string $method, string $organization, string $user): void
    {
        $response = $method === RequestMethodInterface::METHOD_POST
            ? $this->api($method, self::ORGANIZATIONS . '/' . $organization . '/members', ['user_ids' => [$user]])
            : $this->api($method, self::ORGANIZATIONS . '/' . $organization . '/members/' . $user);
        self::assertSame(
            StatusCodeInterface::STATUS_NO_CONTENT,
            $response->getStatusCode(),
            (string) $response->getBody(),
        );
    }

    private function relate(ResourceServer $api, string $object, string $subject, ?Condition $condition = null): void
    {
        $settings = $this->container()->get(ResourceServerRepository::class)->find($api->id)?->authorization;
        self::assertNotNull($settings);
        $this->decisionEngine()->write($settings->store, $settings->modelId, [Tuple::of(
            ObjectRef::fromString($object),
            Relation::fromString('viewer'),
            SubjectRef::fromString($subject),
            $condition,
        )]);
    }

    /** @return list<string> */
    private function membershipsIn(ResourceServer $api, string $organization): array
    {
        return array_map(
            static fn (Tuple $tuple): string => $tuple->toString(),
            $this->decisionEngine()->readByObject(
                $this->storeOf($api),
                ObjectRef::fromString('organization:' . $organization),
            ),
        );
    }

    private function decision(string $token, string $user): bool
    {
        $question = json_encode([
            'subject' => ['type' => 'user', 'id' => $user],
            'action' => ['name' => 'viewer'],
            'resource' => ['type' => 'document', 'id' => 'q3'],
        ], JSON_THROW_ON_ERROR);
        $response = $this->sendAccess(RequestMethodInterface::METHOD_POST, '/access/v1/evaluation', $token, $question);
        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode(), (string) $response->getBody());

        return self::decoded($response)['decision'] === true;
    }
}
