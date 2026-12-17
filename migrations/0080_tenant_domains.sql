-- Custom domains (#518, docs/design/multi-tenancy-organisations.md §2, *Custom domains*, §5.4): a tenant's sign-in
-- pages on a host of its own, once a DNS TXT record proves the tenant controls it. A tenant's rows like every
-- other (docs/design/multi-tenancy.md §3), with one rule across the instance: a host names one tenant, so a name
-- is verified for one tenant at a time. Several may add it, so that nobody holds a name by adding it first.

CREATE TABLE tenant_domains (
    tenant_id uuid NOT NULL DEFAULT clavia_current_tenant()
        CONSTRAINT fk_tenant_domains_tenant REFERENCES tenants (id) ON DELETE CASCADE,
    id uuid NOT NULL,
    -- A lower-case host name of two labels or more (CustomDomainName holds the whole rule).
    name text NOT NULL CONSTRAINT ck_tenant_domains_name CHECK (
        char_length(name) BETWEEN 4 AND 253
        AND name ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$'
    ),
    -- The TXT record's value, which DNS publishes: no secret.
    challenge text NOT NULL CONSTRAINT ck_tenant_domains_challenge
        CHECK (challenge ~ '^clavia-domain-verification=[A-Za-z0-9]{32}$'),
    created_at timestamptz NOT NULL,
    verified_at timestamptz,
    -- Since when a verified domain's record has been missing; it lapses after seven days of it.
    failing_since timestamptz,
    lapsed_at timestamptz,
    CONSTRAINT ck_tenant_domains_failing CHECK (failing_since IS NULL OR verified_at IS NOT NULL),
    CONSTRAINT ck_tenant_domains_lapsed CHECK (lapsed_at IS NULL OR verified_at IS NOT NULL),
    CONSTRAINT tenant_domains_pkey PRIMARY KEY (tenant_id, id),
    CONSTRAINT uq_tenant_domains_name UNIQUE (tenant_id, name)
);

-- The one rule across tenants: a domain serving is verified for one tenant alone. A unique index is checked
-- whatever the policies hide, so a second tenant's verification fails (23505) without reading the first's row.
CREATE UNIQUE INDEX uq_tenant_domains_serving ON tenant_domains (name)
    WHERE verified_at IS NOT NULL AND lapsed_at IS NULL;

ALTER TABLE tenant_domains ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_domains
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());

-- The one question asked before any tenant is in scope: which tenant a request's host is served for. It runs
-- as the tables' owner, whom the policy does not bind, and answers the tenant of a domain serving, nothing of
-- one that is not, and nothing else of any row.
CREATE FUNCTION clavia_tenant_served_at(host text) RETURNS uuid
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, public
    AS $$
        SELECT tenant_id FROM public.tenant_domains
        WHERE name = host AND verified_at IS NOT NULL AND lapsed_at IS NULL
    $$;

-- What a token, a code or a refresh family was issued on: a custom domain, or the tenant's own sign-in host
-- (null). Every host is an issuer of its own (§10, question 1, settled on #518): a code is redeemed, and a family
-- refreshed, on the host that issued it alone, and introspection names a token's own issuer. A domain removed
-- leaves its name here: the tokens it issued are the tenant's still.
ALTER TABLE oauth2_authorization_codes ADD COLUMN custom_domain text;
ALTER TABLE oauth2_refresh_tokens ADD COLUMN custom_domain text;
ALTER TABLE oauth2_access_tokens ADD COLUMN custom_domain text;
