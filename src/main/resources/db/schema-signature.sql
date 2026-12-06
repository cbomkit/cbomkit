-- Compare schema definitions independently of object order and schema name.
WITH application_tables AS (
    SELECT oid, relname, relkind
    FROM pg_class
    WHERE relnamespace = current_schema()::regnamespace
      AND relkind IN ('r', 'p')
      AND relname <> 'flyway_schema_history'
), definitions AS (
    SELECT jsonb_build_array('table', relname, relkind) AS definition
    FROM application_tables
    UNION ALL
    SELECT jsonb_build_array('column', t.relname, a.attname, format_type(a.atttypid, a.atttypmod),
        a.attnotnull, a.attidentity, a.attgenerated, pg_get_expr(d.adbin, t.oid))
    FROM application_tables t
    JOIN pg_attribute a ON a.attrelid = t.oid
    LEFT JOIN pg_attrdef d ON d.adrelid = t.oid AND d.adnum = a.attnum
    WHERE a.attnum > 0 AND NOT a.attisdropped
    UNION ALL
    SELECT jsonb_build_array('constraint', t.relname, c.conname, pg_get_constraintdef(c.oid), c.convalidated)
    FROM application_tables t
    JOIN pg_constraint c ON c.conrelid = t.oid
    UNION ALL
    SELECT jsonb_build_array('index', t.relname, i.relname, pg_get_indexdef(i.oid), p.indisvalid)
    FROM application_tables t
    JOIN pg_index p ON p.indrelid = t.oid
    JOIN pg_class i ON i.oid = p.indexrelid
    UNION ALL
    SELECT jsonb_build_array('sequence', sequencename, data_type, start_value, min_value, max_value,
        increment_by, cycle, cache_size)
    FROM pg_sequences
    WHERE schemaname = current_schema()
)
SELECT replace(definition::text, quote_ident(current_schema()) || '.', '') COLLATE "C" AS signature
FROM definitions
ORDER BY signature;
