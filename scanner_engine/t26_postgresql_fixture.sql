-- Run once in pgAdmin as postgres, connected to the local fyp_lab database.
BEGIN;
DO $$
BEGIN
    IF current_database() <> 'fyp_lab' THEN
        RAISE EXCEPTION 'Connect to the local fyp_lab database before running this fixture';
    END IF;
END;
$$;

CREATE SCHEMA t26_lab;
CREATE TABLE t26_lab.customer_demo (
    customer_id integer,
    contact_email varchar(120),
    phone_number varchar(30),
    national_id text,
    street_address text,
    date_of_birth date,
    password_hash text,
    created_at timestamp
);

GRANT USAGE ON SCHEMA t26_lab TO dbsat_reader;
-- PostgreSQL exposes column metadata with this object privilege.
-- The isolated table is empty and the fixture grants no SELECT on it.
GRANT REFERENCES ON TABLE t26_lab.customer_demo TO dbsat_reader;
COMMIT;
