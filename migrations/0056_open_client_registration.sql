-- Clients that registered themselves with no initial access token (docs/design/open-client-registration.md):
-- how each registration came in, and whether an API accepts the ones nobody vetted.
--
-- `access` is a fact of the registration, never inferred from `initial_access_token_id`, which a purge of
-- the token clears: every existing row came in with a token. An open registration never names one.
ALTER TABLE client_registrations
    ADD COLUMN access text NOT NULL DEFAULT 'protected'
        CONSTRAINT ck_client_registrations_access CHECK (access IN ('protected', 'open')),
    ADD CONSTRAINT ck_client_registrations_open_has_no_token
        CHECK (access = 'protected' OR initial_access_token_id IS NULL);

-- Exposing an API to software nobody checked is the API owner's choice, off by default; never a system
-- API's, which no self-registered client reaches.
ALTER TABLE resource_servers
    ADD COLUMN allow_openly_registered_clients boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT ck_resource_servers_open_clients CHECK (NOT (is_system AND allow_openly_registered_clients));
