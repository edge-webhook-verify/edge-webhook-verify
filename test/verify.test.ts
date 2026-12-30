import { describe, expect, it } from "vitest";
import {
  bytesToHex,
  computeHmacSha256,
  concatBytes,
  timingSafeEqual,
  toBytes,
  verifyDiscord,
  verifyGitHub,
  verifySlack,
  verifyStripe,
} from "../src/index.js";

describe("timingSafeEqual", () => {
  it("returns true for identical byte arrays and false for mismatches", () => {
    const a = new Uint8Array([1, 2, 3, 4]);
    const b = new Uint8Array([1, 2, 3, 4]);
    const c = new Uint8Array([1, 2, 3, 5]);
    const d = new Uint8Array([1, 2, 3]);

    expect(timingSafeEqual(a, b)).toBe(true);
    expect(timingSafeEqual(a, c)).toBe(false);
    expect(timingSafeEqual(a, d)).toBe(false);
  });
});

describe("verifyGitHub", () => {
  it("passes the official GitHub documentation test vector", async () => {
    const result = await verifyGitHub(
      "Hello, World!",
      "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
      "It's a Secret to Everybody",
    );
    expect(result).toEqual({ ok: true });
  });

  it("handles raw Uint8Array payloads with unicode characters", async () => {
    const secret = "whsec_unicode_test";
    const body = JSON.stringify({ message: "héllo 🌍" });
    const raw = toBytes(body);
    const sig = bytesToHex(await computeHmacSha256(secret, raw));

    expect(await verifyGitHub(raw, `sha256=${sig}`, secret)).toEqual({
      ok: true,
    });
  });

  it("rejects malformed and tampered headers", async () => {
    expect(await verifyGitHub("{}", null, "secret")).toEqual({
      ok: false,
      reason: "missing_header",
    });
    expect(await verifyGitHub("{}", "sha1=abc", "secret")).toEqual({
      ok: false,
      reason: "malformed_header",
    });
    expect(
      await verifyGitHub("{}", "sha256=00".padEnd(71, "0"), "secret"),
    ).toEqual({
      ok: false,
      reason: "signature_mismatch",
    });
  });
});

describe("verifyStripe", () => {
  const secret = "whsec_test_secret";
  const body = JSON.stringify({ id: "evt_123", type: "invoice.paid" });
  const now = 1_750_000_000;

  it("verifies valid Stripe signatures including multi-signature rotation windows", async () => {
    const oldSig = bytesToHex(
      await computeHmacSha256("whsec_old_secret", `${now}.${body}`),
    );
    const currentSig = bytesToHex(
      await computeHmacSha256(secret, `${now}.${body}`),
    );
    const header = `t=${now},v1=${oldSig},v1=${currentSig},v0=ignored_test_sig`;

    const result = await verifyStripe(body, header, secret, {
      nowSeconds: now + 30,
      toleranceSeconds: 300,
    });
    expect(result).toEqual({ ok: true });
  });

  it("rejects expired timestamps outside the replay window", async () => {
    const sig = bytesToHex(await computeHmacSha256(secret, `${now}.${body}`));
    const header = `t=${now},v1=${sig}`;

    const result = await verifyStripe(body, header, secret, {
      nowSeconds: now + 301,
      toleranceSeconds: 300,
    });
    expect(result).toEqual({ ok: false, reason: "timestamp_expired" });
  });

  it("rejects malformed headers", async () => {
    expect(await verifyStripe(body, "v1=abc", secret)).toEqual({
      ok: false,
      reason: "malformed_header",
    });
    expect(await verifyStripe(body, "t=notanumber,v1=abcd", secret)).toEqual({
      ok: false,
      reason: "invalid_timestamp",
    });
  });
});

describe("verifySlack", () => {
  it("verifies valid Slack webhook signatures and enforces replay tolerance", async () => {
    const secret = "slack_signing_secret";
    const body = "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J";
    const ts = "1750000000";
    const sig = bytesToHex(
      await computeHmacSha256(secret, `v0:${ts}:${body}`),
    );

    expect(
      await verifySlack(body, `v0=${sig}`, ts, secret, {
        nowSeconds: 1_750_000_100,
      }),
    ).toEqual({ ok: true });

    expect(
      await verifySlack(body, `v0=${sig}`, ts, secret, {
        nowSeconds: 1_750_000_500,
        toleranceSeconds: 300,
      }),
    ).toEqual({ ok: false, reason: "timestamp_expired" });
  });
});

describe("verifyDiscord (Ed25519)", () => {
  it("verifies valid Ed25519 signatures and rejects tampered bodies", async () => {
    const keyPair = (await crypto.subtle.generateKey(
      { name: "Ed25519" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;

    const rawPubKey = new Uint8Array(
      await crypto.subtle.exportKey("raw", keyPair.publicKey),
    );
    const publicKeyHex = bytesToHex(rawPubKey);

    const timestamp = "1750000000";
    const body = JSON.stringify({ type: 1 });
    const message = concatBytes(toBytes(timestamp), toBytes(body));
    const sigBuffer = await crypto.subtle.sign(
      { name: "Ed25519" },
      keyPair.privateKey,
      message,
    );
    const signatureHex = bytesToHex(new Uint8Array(sigBuffer));

    expect(
      await verifyDiscord(body, signatureHex, timestamp, publicKeyHex),
    ).toEqual({ ok: true });

    expect(
      await verifyDiscord(
        JSON.stringify({ type: 2 }),
        signatureHex,
        timestamp,
        publicKeyHex,
      ),
    ).toEqual({ ok: false, reason: "signature_mismatch" });
  });
});
