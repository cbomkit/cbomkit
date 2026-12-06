-- Initial schema exported from the Hibernate ORM mappings.
CREATE SEQUENCE scanresult_seq START WITH 1 INCREMENT BY 50;

CREATE TABLE cbomreadmodel (
    id uuid PRIMARY KEY,
    bom jsonb,
    commit varchar(255),
    createdat timestamp(6),
    packagefolder varchar(255),
    projectidentifier varchar(255),
    repository varchar(255),
    revision varchar(255)
);

CREATE TABLE scan (
    id uuid PRIMARY KEY,
    commithash varchar(255),
    giturl varchar(255),
    packagefolder varchar(255),
    purl varchar(255),
    revision varchar(255)
);

CREATE TABLE scanresult (
    id bigint PRIMARY KEY,
    cbom jsonb,
    endtime timestamp(6),
    language varchar(255),
    numberofscannedfiles integer NOT NULL,
    numberofscannedlines integer NOT NULL,
    starttime timestamp(6)
);

CREATE TABLE scan_scanresult (
    scan_id uuid NOT NULL,
    scanresults_id bigint NOT NULL,
    CONSTRAINT ukanpw895rwnwvgv242ok3jgf0p UNIQUE (scanresults_id),
    CONSTRAINT fkq47eq34woisdpiqdqxi32rjlf FOREIGN KEY (scan_id) REFERENCES scan (id),
    CONSTRAINT fkqdph0ftv93xxtw1ktuty0ap3i FOREIGN KEY (scanresults_id) REFERENCES scanresult (id)
);
