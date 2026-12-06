-- Upgrade the ordinal language mapping from before issue #345.
DO $migration$
DECLARE
    language_type regtype;
    unexpected_ordinal integer;
BEGIN
    -- The baseline and databases that ran the manual migration already store language names.
    SELECT atttypid::regtype INTO STRICT language_type
    FROM pg_attribute
    WHERE attrelid = 'scanresult'::regclass AND attname = 'language' AND NOT attisdropped;

    IF language_type IN ('varchar'::regtype, 'text'::regtype) THEN
        RETURN;
    END IF;

    IF language_type NOT IN ('smallint'::regtype, 'integer'::regtype) THEN
        RAISE EXCEPTION 'Unexpected type for scanresult.language: %', language_type;
    END IF;

    -- Keep writes out between checking the old values and converting the column.
    LOCK TABLE scanresult IN ACCESS EXCLUSIVE MODE;
    SELECT language INTO unexpected_ordinal FROM scanresult WHERE language NOT IN (0, 1, 2) LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'Unexpected language ordinal in scanresult: %', unexpected_ordinal;
    END IF;

    -- Remove the legacy enum constraint and preserve the meaning of each ordinal.
    ALTER TABLE scanresult DROP CONSTRAINT IF EXISTS scanresult_language_check;
    ALTER TABLE scanresult ALTER COLUMN language TYPE varchar(255)
        USING CASE language
            WHEN 0 THEN 'JAVA'
            WHEN 1 THEN 'PYTHON'
            WHEN 2 THEN 'GO'
        END;
END;
$migration$;
