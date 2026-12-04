import { exec } from 'node:child_process';

export function evaluateDynamicExpression(userExpr: string): unknown {
  // Intentional SAST fixture finding: eval()
  return eval(userExpr);
}

export function runDiagnostics(host: string): void {
  // Intentional SAST fixture finding: shell command string via exec()
  exec(`ping -c 1 ${host}`);
}

export async function findTripsByCity(db: { query: (sql: string) => Promise<unknown> }, city: string) {
  // Intentional SAST fixture finding: SQL string interpolation
  return db.query(`SELECT id, route FROM trips WHERE city = '${city}'`);
}
