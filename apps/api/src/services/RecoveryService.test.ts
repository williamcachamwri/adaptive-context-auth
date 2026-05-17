import { beforeEach, describe, expect, it } from "vitest";
import { services } from "./index";

describe("RecoveryService", () => {
  beforeEach(async () => {
    await services.prisma.recoveryCode.deleteMany();
    await services.prisma.user.deleteMany();
  });

  it("accepts a valid recovery code once", async () => {
    const user = await services.prisma.user.create({ data: { email: "rec1@example.com", displayName: "rec" } });
    const codes = await services.recovery.replaceCodesForUser(user.id);
    const firstCode = codes[0];
    if (!firstCode) throw new Error("Missing recovery code");

    const first = await services.recovery.useCode(user.id, firstCode);
    const second = await services.recovery.useCode(user.id, firstCode);

    expect(first).toBe(true);
    expect(second).toBe(false);
  });

  it("rejects invalid recovery code and invalidates old after regenerate", async () => {
    const user = await services.prisma.user.create({ data: { email: "rec2@example.com", displayName: "rec2" } });
    const oldCodes = await services.recovery.replaceCodesForUser(user.id);
    const oldCode = oldCodes[0];
    if (!oldCode) throw new Error("Missing recovery code");
    await services.recovery.replaceCodesForUser(user.id);

    const oldResult = await services.recovery.useCode(user.id, oldCode);
    const wrongResult = await services.recovery.useCode(user.id, "ABCD-EEEE-FFFF");

    expect(oldResult).toBe(false);
    expect(wrongResult).toBe(false);
  });
});
