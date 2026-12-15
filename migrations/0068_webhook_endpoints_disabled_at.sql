-- When a webhook endpoint was switched off (#448): by an operator, or by the worker after five days of
-- failures. Cleared when it is switched on again; null while it is on, and null when it is not known.
ALTER TABLE webhook_endpoints ADD COLUMN disabled_at timestamptz;

-- Endpoints switched off before this column are filled from the audit trail only where it says exactly
-- when. One the worker switched off (`disabled_reason = 'failing'`) has not been switched since, or the
-- reason would have changed, and the worker switches off only an endpoint that is on: its newest
-- `webhook.disabled` is the moment. One an operator switched off stays null: the trail recorded that
-- switch as `webhook.updated` naming `is_enabled`, never which way, and a request restating the state
-- it was in recorded the same, so any instant taken from it would be a guess. So does one whose events
-- were purged. The trail is purged by age only, so the newest event it still holds is the newest there was.
UPDATE webhook_endpoints e SET disabled_at = switched_off.occurred_at
FROM (
    SELECT target_id, max(occurred_at) AS occurred_at
    FROM audit_events
    WHERE type = 'webhook.disabled'
        AND target_type = 'webhook'
        AND outcome = 'success'
        AND details ->> 'reason' = 'failing'
    GROUP BY target_id
) switched_off
WHERE e.id::text = switched_off.target_id
    AND NOT e.is_enabled
    AND e.disabled_reason = 'failing';

ALTER TABLE webhook_endpoints ADD CONSTRAINT ck_webhook_endpoints_disabled_at
    CHECK (NOT is_enabled OR disabled_at IS NULL);
