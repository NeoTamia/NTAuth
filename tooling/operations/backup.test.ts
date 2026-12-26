// deploy/scripts/backup-postgres.sh with stand-ins for `docker` (pg_dump) and `gpg` on PATH: checks
// what the NTAuthBackupMissing alert reads (NTAUTH-130). Run with `bun test tooling/operations`.
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { chmod, mkdir, mkdtemp, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const script = resolve(import.meta.dir, "../../deploy/scripts/backup-postgres.sh");
let directory: string;

async function stub(name: string, body: string) {
  const path = join(directory, "bin", name);
  await writeFile(path, `#!/usr/bin/env bash\n${body}\n`);
  await chmod(path, 0o755);
}

async function backup(extra: Record<string, string> = {}) {
  const child = Bun.spawn(["bash", script], {
    cwd: directory,
    env: {
      PATH: `${join(directory, "bin")}:${process.env.PATH}`,
      BACKUP_DIR: join(directory, "backups"),
      BACKUP_GPG_RECIPIENT: "drill@example.test",
      ...extra,
    },
    stdout: "pipe",
    stderr: "pipe",
  });
  const [code, stderr] = await Promise.all([child.exited, new Response(child.stderr).text()]);
  return { code, stderr };
}

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), "ntauth-backup-"));
  await mkdir(join(directory, "bin"));
  await mkdir(join(directory, "metrics"));
  // `docker compose ... exec -T postgres pg_dump ...` prints a dump; `gpg ... --output <file>` copies stdin.
  await stub("docker", 'printf "PGDMP fake dump"');
  await stub("gpg", 'while (($#)); do [[ $1 == --output ]] && out=$2; shift; done; cat > "$out"');
});

afterEach(() => rm(directory, { recursive: true, force: true }));

describe("NTAUTH-130 backup metric", () => {
  test("a successful backup writes ntauth_backup_last_success_timestamp_seconds for the textfile collector", async () => {
    const metrics = join(directory, "metrics", "ntauth_backup.prom");
    const before = Math.floor(Date.now() / 1000);
    const { code, stderr } = await backup({ BACKUP_METRICS_FILE: metrics });
    expect(stderr).toBe("");
    expect(code).toBe(0);

    const text = await Bun.file(metrics).text();
    expect(text).toContain("# TYPE ntauth_backup_last_success_timestamp_seconds gauge\n");
    const value = Number(/^ntauth_backup_last_success_timestamp_seconds (\d+)$/m.exec(text)?.[1]);
    expect(value).toBeGreaterThanOrEqual(before);
    expect(value).toBeLessThanOrEqual(Math.floor(Date.now() / 1000));
    // Readable by the node exporter, unlike the dumps (0600); no temporary file left behind.
    expect((await stat(metrics)).mode & 0o777).toBe(0o644);
    expect(await readdir(join(directory, "metrics"))).toEqual(["ntauth_backup.prom"]);

    const files = await readdir(join(directory, "backups"));
    const manifest = files.find(file => file.endsWith(".json")) ?? "";
    const createdAt = (await Bun.file(join(directory, "backups", manifest)).json()).created_at;
    expect(Date.parse(createdAt) / 1000).toBe(value);
  });

  test("a failed backup leaves the previous metric untouched, so the alert ages", async () => {
    const metrics = join(directory, "metrics", "ntauth_backup.prom");
    await writeFile(metrics, "ntauth_backup_last_success_timestamp_seconds 1\n");
    await stub("docker", "exit 1");
    await stub("gpg", 'while (($#)); do [[ $1 == --output ]] && out=$2; shift; done; cat > "$out"; exit 2');
    const { code } = await backup({ BACKUP_METRICS_FILE: metrics });
    expect(code).not.toBe(0);
    expect(await Bun.file(metrics).text()).toBe("ntauth_backup_last_success_timestamp_seconds 1\n");
    expect(await readdir(join(directory, "metrics"))).toEqual(["ntauth_backup.prom"]);
    expect(await readdir(join(directory, "backups"))).toEqual([]);
  });

  test("without BACKUP_METRICS_FILE no metric is written", async () => {
    expect((await backup()).code).toBe(0);
    expect(await readdir(join(directory, "metrics"))).toEqual([]);
  });
});
