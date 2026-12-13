Feature: A signed request, encrypted to the server
  An application signs its authorization request with a key it registered and encrypts it to the server's
  encryption key, read from the JWKS over TLS (RFC 9101 §6.1): it crosses the browser unreadable, survives the
  real login page, and yields a code for what it asked.

  Background:
    Given a person who signs in with a password
    And an application that allows signing in and refreshing, redirecting to "https://app.clavia.test/callback"
    And the application signs its requests with a key it registered

  Scenario: An encrypted request object by value, through the login page
    When the person signs in to the application through an encrypted request object, asking for "openid email"
    And the application redeems the code with its verifier
    Then the token response is not cacheable and carries an access token and an ID token
    And the ID token verifies against the published keys and names the person
