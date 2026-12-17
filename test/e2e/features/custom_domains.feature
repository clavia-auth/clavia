Feature: A tenant on a domain of its own
  acme serves its sign-in pages and endpoints on a domain of its own once a TXT record in the domain's zone proves
  acme controls it, beside auth.acme.clavia.test, and stops once the record lapses
  (docs/design/multi-tenancy-organisations.md §5.4). Each host is an issuer of its own.

  Scenario: A domain serves acme once proven, as an issuer of its own, and stops when its record lapses
    Given acme's operator adds a custom domain under e2e-customer.test
    Then the domain serves nothing while its record is not found
    When the record the domain names is published in its zone, and acme's operator asks for it to be looked for
    Then the domain serves acme's discovery, naming itself as the issuer, over a certificate got on demand
    And acme's own sign-in host still names itself as the issuer
    When the record is withdrawn, and has been missing for a week
    Then the domain serves nothing any more, and acme's operator reads it as lapsed
