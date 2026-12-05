-- Offering a passkey after a sign-in without one (docs/design/passkey-policies.md §5.4): switched per
-- connection, on a pool or the `email` connection only, where accounts are this server's own. Off by
-- default, so nothing changes for existing deployments.
ALTER TABLE connections
    ADD COLUMN offer_passkeys boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT ck_connections_offer_passkeys
        CHECK (NOT offer_passkeys OR strategy IN ('database', 'passwordless'));
