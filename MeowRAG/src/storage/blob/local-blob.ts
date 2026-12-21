/**
 * Local filesystem TTL BlobSpillStore (zero-Docker persistent substitute for S3/MinIO).
 */

import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";

import type { BlobSpillStore } from "../../domain/protocols.js";

export class LocalFileBlobSpillStore implements BlobSpillStore {
  private readonly root: string;

  public constructor(rootDir: string) {
    const resolvedRoot = path.resolve(rootDir);
    fs.mkdirSync(resolvedRoot, { recursive: true });
    this.root = fs.realpathSync(resolvedRoot);
  }

  private resolveContained(candidate: string, label: string): string {
    const tail: string[] = [];
    let cur = candidate;
    while (!fs.existsSync(cur)) {
      try {
        const lst = fs.lstatSync(cur);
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
    const realAncestor = fs.realpathSync(cur);
    const realTarget = tail.length > 0 ? path.join(realAncestor, ...tail) : realAncestor;
    if (path.dirname(realTarget) !== this.root) {
      throw new Error(`Path traversal or symlink escape blocked for key: ${JSON.stringify(label)}`);
    }
    return realTarget;
  }

  private safePath(key: string): string {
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
    const candidate = path.resolve(this.root, key);
    if (path.dirname(candidate) !== this.root) {
      throw new Error(`Path traversal blocked for key: ${JSON.stringify(key)}`);
    }
    return this.resolveContained(candidate, key);
  }

  public async putSpill(
    key: string,
    content: string,
    options: { ttlSeconds?: number } = {},
  ): Promise<string> {
    const ttlSeconds = options.ttlSeconds ?? 604800;
    const target = this.safePath(key);
    const meta = this.resolveContained(`${target}.meta.json`, `${key}.meta.json`);
    await fsp.writeFile(target, content, "utf8");
    await fsp.writeFile(
      meta,
      JSON.stringify({ expires_at: Date.now() / 1000 + ttlSeconds }),
      "utf8",
    );
    return `spill://file/${key}`;
  }

  public async getSpill(spillUri: string): Promise<string | null> {
    const prefix = "spill://file/";
    if (!spillUri.startsWith(prefix)) {
      return null;
    }
    const key = spillUri.slice(prefix.length);
    const target = this.safePath(key);
    const meta = this.resolveContained(`${target}.meta.json`, `${key}.meta.json`);
    if (!fs.existsSync(target)) {
      return null;
    }
    if (fs.existsSync(meta)) {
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
    let removed = 0;
    const now = Date.now() / 1000;
    const entries = await fsp.readdir(this.root);
    for (const name of entries) {
      if (!name.endsWith(".meta.json")) {
        continue;
      }
      const metaPath = path.join(this.root, name);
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
