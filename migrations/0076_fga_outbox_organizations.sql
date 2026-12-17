-- Organisations in fine-grained authorization (#514, docs/design/multi-tenancy-organisations.md §2): the identity
-- feed brings an organisation's members into step too, `organization:<id>`, in the store of every API whose model
-- declares the type.
--
-- `organization` becomes one of Clavia's types, written by Clavia alone. A model an API set up before declaring a type
-- of its own by that name would now mean something else, and its relationships would be taken for Clavia's: rename
-- the type in that model (PUT …/authorization) before upgrading. Refused here rather than discovered later.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM resource_servers, jsonb_array_elements(authorization_model::jsonb -> 'type_definitions') AS definition
        WHERE authorization_model IS NOT NULL AND definition ->> 'type' = 'organization'
    ) THEN
        RAISE EXCEPTION 'An API''s authorization model declares a type "organization", which becomes Clavia''s: '
            'rename it in that model before upgrading (docs/guides/fine-grained-authorization.md).';
    END IF;
END
$$;

ALTER TABLE fga_outbox DROP CONSTRAINT ck_fga_outbox_subject;
ALTER TABLE fga_outbox ADD CONSTRAINT ck_fga_outbox_subject
    CHECK (subject = '*' OR subject ~ '^(user|role|client|organization):.+$');
