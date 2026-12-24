/**
 * Local filesystem TTL BlobSpillStore (zero-Docker persistent substitute for S3/MinIO).
 * Uses non-blocking `node:fs/promises` exclusively.
 */

import crypto from "node:crypto";
import fsp from "node:fs/promises";
import path from "node:path";

import type { BlobSpillStore } from "../../domain/protocols.js";

async function pathExists(p: string): Promise<boolean> {
  try {
    await fsp.access(p);
    return true;
  } catch {
    return false;
  }
}

export class LocalFileBlobSpillStore implements BlobSpillStore {
  private readonly rawRoot: string;
  private resolvedRootPromise: Promise<string> | null = null;

  public constructor(rootDir: string) {
    this.rawRoot = path.resolve(rootDir);
  }

  private async ensureRoot(): Promise<string> {
    if (!this.resolvedRootPromise) {
      this.resolvedRootPromise = (async () => {
        await fsp.mkdir(this.rawRoot, { recursive: true });
        return fsp.realpath(this.rawRoot);
      })();
    }
    return this.resolvedRootPromise;
  }

  private async resolveContained(
    root: string,
    candidate: string,
    label: string,
  ): Promise<string> {
    const tail: string[] = [];
    let cur = candidate;
    while (!(await pathExists(cur))) {
      try {
        const lst = await fsp.lstat(cur);
        if (lst.isSymbolicLink()) {
          throw new Error(`Symlink escape blocked for key: ${JSON.stringify(label)}`);
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          throw err;
        }
      }
      const parent = path.dirname(cur);
      if (parent === cur) {
        break;
      }
      tail.unshift(path.basename(cur));
      cur = parent;
    }
    const realAncestor = await fsp.realpath(cur);
    const realTarget = tail.length > 0 ? path.join(realAncestor, ...tail) : realAncestor;
    if (path.dirname(realTarget) !== root) {
      throw new Error(`Path traversal or symlink escape blocked for key: ${JSON.stringify(label)}`);
    }
    return realTarget;
  }

  private async safePath(key: string): Promise<{ root: string; target: string }> {
    if (
      !key ||
      key === "." ||
      key.includes("/") ||
      key.includes("\\") ||
      key.includes("..") ||
      key.includes("\0")
    ) {
      throw new Error(`Unsafe single-segment spill key: ${JSON.stringify(key)}`);
    }
    const root = await this.ensureRoot();
    const candidate = path.resolve(root, key);
    if (path.dirname(candidate) !== root) {
      throw new Error(`Path traversal blocked for key: ${JSON.stringify(key)}`);
    }
    const target = await this.resolveContained(root, candidate, key);
    return { root, target };
  }

  public async putSpill(
    key: string,
    content: string,
    options: { ttlSeconds?: number } = {},
  ): Promise<string> {
    const ttlSeconds = options.ttlSeconds ?? 604800;
    const { root, target } = await this.safePath(key);
    const meta = await this.resolveContained(root, `${target}.meta.json`, `${key}.meta.json`);
    const nonce = `${process.pid}.${crypto.randomBytes(6).toString("hex")}`;
    const tmpTarget = `${target}.tmp.${nonce}`;
    const tmpMeta = `${meta}.tmp.${nonce}`;
    await fsp.writeFile(tmpTarget, content, "utf8");
    await fsp.rename(tmpTarget, target);
    await fsp.writeFile(
      tmpMeta,
      JSON.stringify({ expires_at: Date.now() / 1000 + ttlSeconds }),
      "utf8",
    );
    await fsp.rename(tmpMeta, meta);
    return `spill://file/${key}`;
  }

  public async getSpill(spillUri: string): Promise<string | null> {
    const prefix = "spill://file/";
    if (!spillUri.startsWith(prefix)) {
      return null;
    }
    const key = spillUri.slice(prefix.length);
    const { root, target } = await this.safePath(key);
    const meta = await this.resolveContained(root, `${target}.meta.json`, `${key}.meta.json`);
    if (!(await pathExists(target))) {
      return null;
    }
    if (await pathExists(meta)) {
      const info = JSON.parse(await fsp.readFile(meta, "utf8")) as { expires_at?: number };
      if (Date.now() / 1000 > Number(info.expires_at ?? 0)) {
        await fsp.rm(target, { force: true });
        await fsp.rm(meta, { force: true });
        return null;
      }
    }
    return fsp.readFile(target, "utf8");
  }

  public async cleanupExpired(): Promise<number> {
    const root = await this.ensureRoot();
    let removed = 0;
    const now = Date.now() / 1000;
    const entries = await fsp.readdir(root);
    for (const name of entries) {
      if (!name.endsWith(".meta.json")) {
        continue;
      }
      const metaPath = path.join(root, name);
      try {
        const info = JSON.parse(await fsp.readFile(metaPath, "utf8")) as { expires_at?: number };
        if (now > Number(info.expires_at ?? 0)) {
          const dataPath = metaPath.slice(0, -".meta.json".length);
          await fsp.rm(dataPath, { force: true });
          await fsp.rm(metaPath, { force: true });
          removed += 1;
        }
      } catch {
        continue;
      }
    }
    return removed;
  }
}
