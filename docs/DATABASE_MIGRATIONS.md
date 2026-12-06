# Database migrations

Flyway runs [versioned SQL migrations](../src/main/resources/db/migration/) at backend startup, then
Hibernate validates the schema. An empty PostgreSQL schema is initialized automatically. Check
`/q/health/ready` for the current schema version and pending migration count.

## Adopt an existing database

Before upgrading an existing CBOMkit 2.x database without Flyway history, stop the old backend and
take a verified backup. The adoption version is `202612061910`. Automatic baselining is disabled.

1. Point a Flyway 12 CLI at a disposable, empty reference database with `FLYWAY_URL`, `FLYWAY_USER`
   and `FLYWAY_PASSWORD`, then apply the baseline only.

   ```shell
   flyway -locations=filesystem:src/main/resources/db/migration -target=202612061910 migrate
   ```

2. Configure PostgreSQL services `cbomkit_reference` and `cbomkit_existing` in `.pg_service.conf`
   with secure credentials from `.pgpass` or another supported source. Point both services at the
   schema used by CBOMkit. Run the read-only comparison from the repository root.

   ```shell
   (
     set -e
     export PGOPTIONS='-c default_transaction_read_only=on'
     psql -XAt -v ON_ERROR_STOP=1 'service=cbomkit_reference' -f src/main/resources/db/schema-signature.sql > reference-schema.txt
     psql -XAt -v ON_ERROR_STOP=1 'service=cbomkit_existing' -f src/main/resources/db/schema-signature.sql > existing-schema.txt
     test -s reference-schema.txt
     diff -u reference-schema.txt existing-schema.txt
   )
   ```

   Review the diff before continuing. The known legacy differences are an ordinal `scanresult.language`
   with its [enum constraint](https://github.com/cbomkit/cbomkit/issues/345), missing `scan.packagefolder`,
   `scan.purl` or `cbomreadmodel.packagefolder` columns, and an old `scan.subfolder` column. Startup
   migrations convert the ordinals and add the missing columns. The extra `subfolder` column can stay.
   Resolve any other differences before baselining.

3. Point the Flyway CLI at the verified existing database and record the baseline.

   ```shell
   flyway -locations=filesystem:src/main/resources/db/migration -baselineVersion=202612061910 \
     -baselineDescription=cbomkit_initial_schema baseline
   flyway -locations=filesystem:src/main/resources/db/migration info
   ```

4. Start the new backend. Check readiness and verify that existing CBOMs are still readable.

## Add a migration

Use `V<YYYYMMDDHHMM>__description.sql` with a unique UTC timestamp later than the versions already
merged. Keep merged migrations intact so Flyway can validate their checksums. Run
`make check-db-migrations` against a local PostgreSQL database to check schema compatibility and upgrades.
