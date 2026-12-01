-- Login credentials: one row per customer. The customer id is the id the customer service knows.
CREATE TABLE credentials (
    customer_id   VARCHAR(64)              NOT NULL PRIMARY KEY,
    email         VARCHAR(320)             NOT NULL,
    password_hash VARCHAR(100)             NOT NULL,
    created_at    TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE UNIQUE INDEX credentials_email_uq ON credentials (email);

-- Sessions: one per login. A token is valid only while its session is neither expired nor revoked.
CREATE TABLE sessions (
    id          UUID                     NOT NULL PRIMARY KEY,
    customer_id VARCHAR(64)              NOT NULL REFERENCES credentials (customer_id),
    created_at  TIMESTAMP WITH TIME ZONE NOT NULL,
    expires_at  TIMESTAMP WITH TIME ZONE NOT NULL,
    revoked_at  TIMESTAMP WITH TIME ZONE
);

CREATE INDEX sessions_expires_at_idx ON sessions (expires_at);
CREATE INDEX sessions_customer_id_idx ON sessions (customer_id);
