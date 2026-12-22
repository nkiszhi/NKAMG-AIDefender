-- TXY preparation only. Provision a dedicated writable MySQL database first.
-- Target and privileges require review before manual execution.
USE aidefender_trace;

CREATE TABLE IF NOT EXISTS trace_sample (
  sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  names JSON NOT NULL,
  md5 CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  sha1 CHAR(40) CHARACTER SET ascii COLLATE ascii_bin NULL,
  imphash VARCHAR(64) NULL,
  file_type VARCHAR(255) NULL,
  file_size BIGINT UNSIGNED NULL,
  first_submission DATETIME NULL,
  vt_malicious INT UNSIGNED NULL,
  vt_suspicious INT UNSIGNED NULL,
  vt_undetected INT UNSIGNED NULL,
  tags JSON NOT NULL,
  iocs JSON NOT NULL,
  attack JSON NOT NULL,
  behavior JSON NOT NULL,
  report_flags JSON NOT NULL,
  search_document JSON NOT NULL,
  index_status ENUM('pending','indexed','error') NOT NULL DEFAULT 'pending',
  index_error TEXT NULL,
  imported_at DATETIME NOT NULL,
  updated_at DATETIME NOT NULL,
  PRIMARY KEY (sha256),
  KEY ix_first_submission (first_submission),
  KEY ix_file_type (file_type),
  KEY ix_index_status (index_status)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS trace_report (
  sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  report_type ENUM('file','behavior','mitre') NOT NULL,
  relative_path VARCHAR(1024) NOT NULL,
  report_file_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  file_size BIGINT UNSIGNED NOT NULL,
  source_mtime DATETIME NOT NULL,
  present TINYINT(1) NOT NULL DEFAULT 1,
  imported_at DATETIME NOT NULL,
  PRIMARY KEY (sha256, report_type),
  CONSTRAINT fk_trace_report_sample FOREIGN KEY (sha256)
    REFERENCES trace_sample (sha256) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS trace_import_issue (
  issue_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  source_path VARCHAR(1024) NOT NULL,
  issue_type VARCHAR(64) NOT NULL,
  message TEXT NOT NULL,
  created_at DATETIME NOT NULL,
  PRIMARY KEY (issue_id),
  KEY ix_issue_sha (sha256),
  KEY ix_issue_created (created_at)
) ENGINE=InnoDB;
