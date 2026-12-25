-- Project console accounts store their full RAM username in masked.
ALTER TABLE program_secrets MODIFY COLUMN masked VARCHAR(64) NOT NULL;
