-- Roles given within an organisation (#512, docs/design/multi-tenancy-organisations.md §2): the tenant's roles,
-- assigned to a member for that organisation alone. Inside the organisation a person holds their tenant-wide roles
-- (`user_roles`) and these; outside it, the tenant-wide ones alone.
--
-- A table of their own rather than a column of `user_roles` (as the design first had it): a key column cannot be null,
-- and a tenant-wide role has no organisation. Referencing the membership, a role given in an organisation goes when the
-- person leaves it, the organisation is deleted, or the account is; referencing the role, when the role is deleted.

CREATE TABLE organization_member_roles (
    tenant_id uuid NOT NULL DEFAULT clavia_current_tenant()
        CONSTRAINT fk_organization_member_roles_tenant REFERENCES tenants (id) ON DELETE CASCADE,
    organization_id varchar(20) NOT NULL,
    user_id uuid NOT NULL,
    role_id varchar(20) NOT NULL,
    assigned_at timestamptz NOT NULL,
    CONSTRAINT organization_member_roles_pkey PRIMARY KEY (tenant_id, organization_id, user_id, role_id),
    CONSTRAINT organization_member_roles_member_fkey
        FOREIGN KEY (tenant_id, organization_id, user_id)
        REFERENCES organization_members (tenant_id, organization_id, user_id) ON DELETE CASCADE,
    CONSTRAINT organization_member_roles_role_id_fkey
        FOREIGN KEY (tenant_id, role_id) REFERENCES roles (tenant_id, id) ON DELETE CASCADE
);

-- What a person holds in an organisation is read by the key; deleting a role reaches its assignments by this one.
CREATE INDEX ix_organization_member_roles_role ON organization_member_roles (tenant_id, role_id);

ALTER TABLE organization_member_roles ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON organization_member_roles
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
