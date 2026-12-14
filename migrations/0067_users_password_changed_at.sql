-- When an account's password was last set (#416): chosen at sign-up, given by an operator, reset through
-- a link, or brought by an import. Hashing the same password again at sign-in leaves it alone, and
-- removing the password clears it. Null without a password, and null when it is not known.
ALTER TABLE users ADD COLUMN password_changed_at timestamptz;

-- Accounts from before this column are filled from the audit trail where it says when their password was
-- last set: a sign-up, an operator's change with a password, a reset. An account created with a password
-- by an operator or an import (`user.created`, which does not say whether it had one), one whose events
-- were purged, and one whose password was removed after its last recorded change stay null: unknown,
-- never guessed. The trail is purged by age only, so the newest event it still holds is the newest there was.
UPDATE users u SET password_changed_at = last_set.occurred_at
FROM (
    SELECT target_id, max(occurred_at) AS occurred_at
    FROM audit_events
    WHERE target_type = 'user'
        AND outcome = 'success'
        AND (
            type IN ('user.signed_up', 'user.password_reset')
            OR (type = 'user.updated' AND details -> 'fields' ? 'has_password')
        )
    GROUP BY target_id
) last_set
WHERE u.id::text = last_set.target_id
    AND u.password_hash IS NOT NULL
    AND NOT EXISTS (
        SELECT 1 FROM audit_events removed
        WHERE removed.type = 'user.password_removed'
            AND removed.target_type = 'user'
            AND removed.target_id = last_set.target_id
            AND removed.occurred_at >= last_set.occurred_at
    );

ALTER TABLE users ADD CONSTRAINT ck_users_password_changed_at
    CHECK (password_hash IS NOT NULL OR password_changed_at IS NULL);
