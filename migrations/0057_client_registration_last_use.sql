-- When a self-registered client was last issued a token, to the day (docs/design/open-client-registration.md
-- §2): how an unvetted client nobody uses any more is found and deleted. Existing rows start from their first use.
ALTER TABLE client_registrations ADD COLUMN last_used_at timestamptz;

UPDATE client_registrations SET last_used_at = first_used_at WHERE first_used_at IS NOT NULL;

-- The purge's two open passes: never used, and idle.
CREATE INDEX ix_client_registrations_open_never_used
    ON client_registrations (registered_at) WHERE access = 'open' AND first_used_at IS NULL;
CREATE INDEX ix_client_registrations_open_last_used
    ON client_registrations (last_used_at) WHERE access = 'open';
