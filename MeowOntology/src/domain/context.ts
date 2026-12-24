/**
 * Tenant- and ACL-scoped Ontology Context (fail-closed authorization).
 */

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
    this.tenantId = tid;
    this.userId = uid;
    const roles = input.aclRoles ? [...input.aclRoles].map((r) => r.trim()).filter(Boolean) : ["public"];
    this.aclRoles = new Set(roles.length > 0 ? roles : ["public"]);
  }

  public canAccessRoles(resourceRoles: Iterable<string>): boolean {
    const req = new Set(resourceRoles);
    if (req.size === 0) {
      return this.aclRoles.has("admin");
    }
    if (req.has("public") || this.aclRoles.has("admin")) {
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
