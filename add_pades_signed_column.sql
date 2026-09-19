-- Run this in SSMS against the 'signature' database before restarting the backend.
-- Adds the pades_signed column used to track whether the embedded PAdES
-- digital signature (ETSI EN 319 142) was successfully applied to a document.

IF COL_LENGTH('documents', 'pades_signed') IS NULL
    ALTER TABLE documents ADD pades_signed BIT NOT NULL DEFAULT 0;
GO
