/**
 * Tenant- and ACL-scoped Ontology Context (fail-closed authorization).
 */

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

const WRITE_ROLES: ReadonlySet<string> = new Set(["admin", "writer", "editor", "ops"]);

export interface OntologyContextInput {
  tenantId: string;
  userId: string;
  aclRoles?: Iterable<string>;
}

export class OntologyContext {
  public readonly tenantId: string;
  public readonly userId: string;
  public readonly aclRoles: ReadonlySet<string>;

  public constructor(input: OntologyContextInput) {
    const tid = input.tenantId.trim();
    const uid = input.userId.trim();
    if (!tid || !uid) {
      throw new Error("OntologyContext requires non-empty tenantId and userId.");
    }
    if (hasControlChars(tid) || hasControlChars(uid)) {
      throw new Error("OntologyContext tenantId and userId must not contain control characters.");
    }
    this.tenantId = tid;
    this.userId = uid;
    if (input.aclRoles === undefined) {
      this.aclRoles = new Set(["public"]);
    } else {
      const normalized = [...input.aclRoles]
        .map((r) => r.trim())
        .filter((r) => r.length > 0 && !hasControlChars(r));
      // Fail-closed: explicit empty role list stays empty (never silently elevated to "public").
      this.aclRoles = new Set(normalized);
    }
  }

  public isAdmin(): boolean {
    return this.aclRoles.has("admin");
  }

  public canWrite(): boolean {
    for (const role of this.aclRoles) {
      if (WRITE_ROLES.has(role)) {
        return true;
      }
    }
    return false;
  }

  public canAccessRoles(resourceRoles: Iterable<string>): boolean {
    const req = new Set(
      [...resourceRoles].map((r) => r.trim()).filter((r) => r.length > 0),
    );
    if (this.aclRoles.has("admin")) {
      return true;
    }
    if (req.size === 0) {
      return false;
    }
    if (this.aclRoles.size === 0) {
      return false;
    }
    if (req.has("public")) {
      return true;
    }
    for (const role of req) {
      if (this.aclRoles.has(role)) {
        return true;
      }
    }
    return false;
  }
}
