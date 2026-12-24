-- اختياري: البرنامج ينشئ القاعدة والجداول تلقائياً عند أول فتح
CREATE DATABASE IF NOT EXISTS attendance CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE attendance;
CREATE TABLE IF NOT EXISTS docs (
  col VARCHAR(32) NOT NULL, id VARCHAR(190) NOT NULL, data LONGTEXT NOT NULL,
  updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (col,id)
) DEFAULT CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci;
-- جديد (أمان): جدول تحديد محاولات الدخول الخاطئة (يُنشأ تلقائياً أيضاً)
CREATE TABLE IF NOT EXISTS login_throttle (
  k CHAR(64) NOT NULL PRIMARY KEY, tries INT NOT NULL DEFAULT 0,
  first_ts INT NOT NULL DEFAULT 0, locked_until INT NOT NULL DEFAULT 0
) DEFAULT CHARSET=utf8mb4;
