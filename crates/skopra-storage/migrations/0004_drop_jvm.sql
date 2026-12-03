-- Drop unused Java JVM telemetry table while preserving existing SQLite WAL DB compatibility cleanly.
DROP TABLE IF EXISTS jvm_metrics;
