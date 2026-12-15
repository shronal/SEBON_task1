-- Supports per-activity progress status and Unicode progress notes.
-- Safe to re-run: status column is added only when it does not exist.
IF COL_LENGTH('dbo.policy_progress_detail', 'policy_progress_status_id') IS NULL
BEGIN
    ALTER TABLE dbo.policy_progress_detail
    ADD policy_progress_status_id int NULL;
END;
GO

ALTER TABLE dbo.policy_progress_detail
ALTER COLUMN policy_progress_detail_desc nvarchar(max) NULL;
GO
