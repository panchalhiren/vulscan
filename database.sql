-- VulnScan Database Schema
CREATE DATABASE IF NOT EXISTS vulnscan CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE vulnscan;

CREATE TABLE users (
    user_id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('user','admin') NOT NULL DEFAULT 'user',   -- the first registered user is made admin automatically
    is_blocked TINYINT(1) NOT NULL DEFAULT 0,
    alert_email TINYINT(1) NOT NULL DEFAULT 1,           -- email on new Critical/High in full scans
    alert_passive TINYINT(1) NOT NULL DEFAULT 0,         -- ... and in extension (passive) scans
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE password_resets (
    reset_id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    token_hash CHAR(64) NOT NULL UNIQUE,
    expires_at DATETIME NOT NULL,
    used_at DATETIME NULL DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE verified_domains (
    domain_id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    domain VARCHAR(253) NOT NULL,
    token CHAR(32) NOT NULL,
    verified_at DATETIME NULL DEFAULT NULL,
    verify_method VARCHAR(10) NULL DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_user_domain (user_id, domain),
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE scan_requests (
    scan_id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    website_url VARCHAR(500) NOT NULL,
    scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    status ENUM('Pending','Completed','Failed') NOT NULL DEFAULT 'Pending',
    scan_mode ENUM('passive','full') NOT NULL DEFAULT 'full',
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE vulnerabilities (
    vulnerability_id INT AUTO_INCREMENT PRIMARY KEY,
    scan_id INT NOT NULL,
    vuln_type VARCHAR(100) NOT NULL,
    severity ENUM('Low','Medium','High','Critical') NOT NULL,
    description TEXT NOT NULL,
    remediation TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scan_requests(scan_id) ON DELETE CASCADE
);

CREATE TABLE reports (
    report_id INT AUTO_INCREMENT PRIMARY KEY,
    scan_id INT NOT NULL UNIQUE,
    summary TEXT NOT NULL,
    generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scan_requests(scan_id) ON DELETE CASCADE
);

CREATE TABLE feedback (
    feedback_id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    scan_id INT NOT NULL,
    comments TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE,
    FOREIGN KEY (scan_id) REFERENCES scan_requests(scan_id) ON DELETE CASCADE
);

-- Browser-extension API tokens (only a SHA-256 hash of each token is stored)
CREATE TABLE api_tokens (
    token_id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    token_hash CHAR(64) NOT NULL UNIQUE,
    label VARCHAR(100) NOT NULL DEFAULT 'Browser extension',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMP NULL DEFAULT NULL,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

-- Failed logins, for brute-force lockout
CREATE TABLE login_attempts (
    attempt_id INT AUTO_INCREMENT PRIMARY KEY,
    ip VARCHAR(45) NOT NULL,
    email VARCHAR(150) NOT NULL,
    attempted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_login_attempts (ip, email, attempted_at)
);
