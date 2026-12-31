-- Database Schema untuk Proyek UAS Kriptografi (Model B)
-- Target: MySQL 8.0 (Laragon / phpMyAdmin / HeidiSQL)

CREATE DATABASE IF NOT EXISTS rfid_security_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE rfid_security_db;

-- 1. Tabel Daftar Kartu RFID Terdaftar
CREATE TABLE IF NOT EXISTS registered_cards (
  id INT AUTO_INCREMENT PRIMARY KEY,
  uid VARCHAR(32) NOT NULL UNIQUE,
  owner_name VARCHAR(100) NOT NULL,
  role VARCHAR(50) NOT NULL DEFAULT 'User',
  active TINYINT(1) NOT NULL DEFAULT 1,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- Data awal kartu uji & simulasi
INSERT IGNORE INTO registered_cards (uid, owner_name, role, active) VALUES
  ('A1B2C3D4', 'Kartu Uji 1', 'Admin', 1),
  ('DEADBEEF', 'Kartu Simulasi', 'Tester', 1);

-- 2. Tabel Log Akses RFID (Metrik S1-S4 untuk Analisis & Grafik)
CREATE TABLE IF NOT EXISTS access_logs (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  scenario ENUM('S1', 'S2', 'S3', 'S4') NOT NULL,
  device_id VARCHAR(50) NOT NULL,
  uid VARCHAR(32) NOT NULL,
  seq INT NOT NULL DEFAULT 0,
  payload_bytes INT NOT NULL DEFAULT 0,
  hmac_us INT NOT NULL DEFAULT 0,
  mem_used_bytes INT NOT NULL DEFAULT 0,
  tls_enabled TINYINT(1) NOT NULL DEFAULT 0,
  hmac_present TINYINT(1) NOT NULL DEFAULT 0,
  hmac_valid TINYINT(1) NOT NULL DEFAULT 0,
  replay_detected TINYINT(1) NOT NULL DEFAULT 0,
  decision ENUM('ALLOW', 'DENY') NOT NULL,
  reason VARCHAR(120) NOT NULL,
  hmac_hex VARCHAR(64) NULL,
  raw_payload TEXT NOT NULL,
  INDEX idx_access_scenario (scenario),
  INDEX idx_access_created (created_at)
) ENGINE=InnoDB;

-- 3. Tabel Log Pengujian Serangan (Spoofing, Tampering, Replay)
CREATE TABLE IF NOT EXISTS attack_logs (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  scenario ENUM('S1', 'S2', 'S3', 'S4') NOT NULL,
  attack_type ENUM('SPOOFING', 'TAMPERING', 'REPLAY') NOT NULL,
  target_uid VARCHAR(32) NOT NULL,
  broker_port INT NOT NULL,
  server_decision ENUM('ALLOW', 'DENY') NOT NULL,
  blocked TINYINT(1) NOT NULL DEFAULT 0,
  reason VARCHAR(120) NOT NULL,
  raw_payload TEXT NOT NULL,
  INDEX idx_attack_scenario (scenario),
  INDEX idx_attack_type (attack_type)
) ENGINE=InnoDB;

-- 4. View Ringkasan Statistik per Skenario (Siap Screenshot phpMyAdmin)
CREATE OR REPLACE VIEW v_scenario_summary AS
SELECT
  scenario,
  COUNT(*) AS total_tx,
  ROUND(AVG(payload_bytes), 2) AS avg_payload_bytes,
  ROUND(AVG(hmac_us), 2) AS avg_hmac_us,
  ROUND(AVG(mem_used_bytes), 2) AS avg_mem_used_bytes,
  SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END) AS allow_count,
  SUM(CASE WHEN decision = 'DENY' THEN 1 ELSE 0 END) AS deny_count,
  SUM(CASE WHEN replay_detected = 1 THEN 1 ELSE 0 END) AS replay_blocked_count
FROM access_logs
GROUP BY scenario
ORDER BY scenario;
