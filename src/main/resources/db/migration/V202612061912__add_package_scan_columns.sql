-- Bring forward the package scanning columns previously added by Hibernate schema update.
ALTER TABLE scan
    ADD COLUMN IF NOT EXISTS packagefolder varchar(255),
    ADD COLUMN IF NOT EXISTS purl varchar(255);

ALTER TABLE cbomreadmodel ADD COLUMN IF NOT EXISTS packagefolder varchar(255);
