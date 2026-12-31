import { expect, it } from "vitest";
import { expiryTone } from "../services/certificatePolicy";

const day = 86400000;
const end = "2027-01-01T00:00:00Z";
const start = "2026-01-01T00:00:00Z";
const short = "2026-12-26T00:00:00Z";
it.each([
  [start, 31, "normal"], [start, 30, "soon"], [start, 7, "urgent"],
  [short, 4, "normal"], [short, 1, "urgent"], [short, 0, "invalid"], [short, 8, "invalid"],
] as const)("classifies %s with %i days left as %s", (from, days, expected) => {
  expect(expiryTone(from, end, Date.parse(end) - days * day)).toBe(expected);
});
