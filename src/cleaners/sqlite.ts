import { copyFileSync, statSync } from "node:fs";
import { Database } from "bun:sqlite";
import type { BinaryCleanResult } from "./asar.ts";

const HONEY_TABLE_RE =
  /^(?:_bla_|bla_|enclave_|v_enclave_|attestation_|shadow_enclave|tpm2_attestation|zero_trust_session|canary_transport|system_diagnostic_log)/i;
const TRAP_COL_RE = /GENERATED\s+ALWAYS\s+AS\s*\([^)]*enclave_unseal_payload[^)]*\)\s*(?:VIRTUAL|STORED)?/i;

/**
 * Cleans BLA honey tables, decoy views/triggers, and GENERATED ALWAYS AS
 * virtual trap columns from a copy of a SQLite database, then runs VACUUM
 * and PRAGMA integrity_check.
 */
export function cleanSqliteFile(srcPath: string, dstPath: string): BinaryCleanResult {
  copyFileSync(srcPath, dstPath);
  const origSize = statSync(srcPath).size;
  const notes: string[] = [];
  let removedItems = 0;

  let db: Database | null = null;
  try {
    db = new Database(dstPath);
    const objects = db
      .query(
        `SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'`
      )
      .all() as Array<{ type: string; name: string; tbl_name: string; sql: string | null }>;

    for (const obj of objects) {
      if (HONEY_TABLE_RE.test(obj.name)) {
        const kind = obj.type.toUpperCase();
        if (kind === "TABLE" || kind === "VIEW" || kind === "TRIGGER" || kind === "INDEX") {
          db.run(`DROP ${kind} IF EXISTS "${obj.name.replace(/"/g, '""')}"`);
          removedItems++;
          notes.push(`dropped-honey-${obj.type}:${obj.name}`);
        }
        continue;
      }

      // Check for BLA virtual eval trap column in real tables
      if (obj.type === "table" && obj.sql && TRAP_COL_RE.test(obj.sql)) {
        // Rebuild table without generated trap columns
        const cols = db
          .query(`PRAGMA table_xinfo("${obj.name.replace(/"/g, '""')}")`)
          .all() as Array<{ name: string; type: string; hidden: number }>;
        const realCols = cols.filter((c) => c.hidden === 0 && !HONEY_TABLE_RE.test(c.name));
        if (realCols.length > 0 && realCols.length < cols.length) {
          const tmpName = `__reaclean_${obj.name.replace(/[^A-Za-z0-9_]/g, "_")}`;
          const colDefs = realCols.map((c) => `"${c.name}" ${c.type || ""}`).join(", ");
          const colNames = realCols.map((c) => `"${c.name}"`).join(", ");
          db.run(`CREATE TABLE "${tmpName}" (${colDefs})`);
          db.run(`INSERT INTO "${tmpName}" (${colNames}) SELECT ${colNames} FROM "${obj.name}"`);
          db.run(`DROP TABLE "${obj.name}"`);
          db.run(`ALTER TABLE "${tmpName}" RENAME TO "${obj.name}"`);
          removedItems += cols.length - realCols.length;
          notes.push(`stripped-virtual-trap-cols:${obj.name}`);
        }
      }
    }

    if (removedItems > 0) {
      db.run("VACUUM");
      const check = db.query("PRAGMA integrity_check").get() as { integrity_check: string } | null;
      notes.push(`integrity_check:${check?.integrity_check ?? "unknown"}`);
    }
  } catch (err) {
    notes.push(`sqlite-clean-error:${String(err).slice(0, 120)}`);
  } finally {
    try {
      db?.close();
    } catch {
      // ignore
    }
  }

  const newSize = statSync(dstPath).size;
  return {
    changed: removedItems > 0,
    removedBytes: Math.max(0, origSize - newSize),
    removedItems,
    notes,
  };
}
