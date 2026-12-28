/**
 * Stage 2 tests confirming MeowGate vision pre-resize & crop delegation to @meowai/core.
 */

import { computeServerResizedSize as coreResized } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  TerminalBusinessError,
  computeServerResizedSize,
  mapCropToOriginal,
} from "../../src/index.js";

describe("Stage 2 MeowGate vision crop alignment", () => {
  it("delegates server pre-resize and absolute-pixel crop mapping canonically to @meowai/core", () => {
    const dims = computeServerResizedSize(3200, 2400);
    expect(dims).toEqual(coreResized(3200, 2400));
    expect(Math.max(dims[0], dims[1])).toBeLessThanOrEqual(1568);

    const mapped = mapCropToOriginal({
      cropBoxAbs: [10, 20, 210, 220],
      resizedDims: dims,
      originalDims: [3200, 2400],
    });
    expect(mapped[2]).toBeGreaterThan(mapped[0]);
    expect(mapped[3]).toBeGreaterThan(mapped[1]);

    let caught: unknown = null;
    try {
      mapCropToOriginal({
        cropBoxAbs: [0.1, 0.2, 0.8, 0.9],
        resizedDims: dims,
        originalDims: [3200, 2400],
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(TerminalBusinessError);
    expect((caught as TerminalBusinessError).error_code).toBe("NORMALIZED_COORDS_FORBIDDEN");
  });
});
