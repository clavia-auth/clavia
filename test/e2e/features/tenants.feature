Feature: Tenants cross nothing
  The stack serves two tenants, the system tenant at auth.clavia.test and acme at auth.acme.clavia.test,
  each its own OpenID provider (docs/design/multi-tenancy.md). The same address is an account in each,
  with a password of its own, and nothing one tenant issues means anything to the other.

  Background:
    Given the same address has an account in the system tenant and in acme, each with its own password
    And each tenant has an application redirecting to "https://app.clavia.test/callback"

  Scenario: A person signs in to acme, and nothing of it reaches the system tenant
    When the person signs in to acme's application with acme's password
    Then the ID token names acme's issuer, and verifies against acme's keys but not the system tenant's
    And acme's userinfo accepts the access token, and the system tenant's refuses it
    And acme's session, sent to the system tenant, signs nobody in
    And acme's password does not sign the person in to the system tenant, but the system tenant's does

  Scenario: A tenant's Management API answers its own tokens alone
    When acme's bootstrap client takes a token for acme's Management API
    Then acme's Management API knows the address by acme's account alone
    And the system tenant's Management API refuses that token
    And acme's management host has no tenants to manage
