-- A third MFA policy for an application or an API (docs/design/passkey-policies.md §2):
-- `phishing_resistant`, the `phr` level as a floor, which only a passkey reaches. The value is new
-- and the default unchanged, so nothing registered before changes.
ALTER TABLE oauth2_clients
    DROP CONSTRAINT ck_oauth2_clients_mfa_policy,
    ADD CONSTRAINT ck_oauth2_clients_mfa_policy
        CHECK (mfa_policy IN ('optional', 'required', 'phishing_resistant'));

ALTER TABLE resource_servers
    DROP CONSTRAINT ck_resource_servers_mfa_policy,
    ADD CONSTRAINT ck_resource_servers_mfa_policy
        CHECK (mfa_policy IN ('optional', 'required', 'phishing_resistant'));
