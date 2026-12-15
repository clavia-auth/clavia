-- Two counts the dashboard's overview asks for (#449), each one call with `per_page=1` and its `total`.

-- `GET /api/v1/users?created_since=…&created_until=…`: the accounts created in a period, newest first.
-- The list was already ordered by `created_at DESC, id` with no index; this one answers the period and
-- the order alike, so counting a week's accounts reads that week's rows only.
CREATE INDEX ix_users_created_at ON users (created_at DESC, id);

-- `GET /api/v1/audit-events?amr=…`: the events whose `amr` detail lists a method, read by containment
-- (`details -> 'amr' @> '["mfa"]'`). `jsonb_path_ops` indexes exactly that operator, and keeps the index
-- small. Most events record no `amr`; theirs is null, which the index holds as one entry each. Beside
-- `ix_audit_events_type` and the period, the planner combines both for the overview's sign-ins.
CREATE INDEX ix_audit_events_amr ON audit_events USING gin ((details -> 'amr') jsonb_path_ops);
