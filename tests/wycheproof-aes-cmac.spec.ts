import { expect, test } from "@playwright/test";
import { CasErrorCode, CmacWrapper, isCasError } from "../src-ts/index";
import { MacTestGroup, bytesToHex, hexToBytes, loadWycheproof } from "./helpers/wycheproof";

type Sign = (key: Uint8Array, message: Uint8Array) => Uint8Array;
type Verify = (key: Uint8Array, message: Uint8Array, tag: Uint8Array) => boolean;

const cmac = new CmacWrapper();
const byKeySize: Record<number, { sign: Sign; verify: Verify }> = {
  128: { sign: cmac.cmacAes128SignBytes.bind(cmac), verify: cmac.cmacAes128VerifyBytes.bind(cmac) },
  256: { sign: cmac.cmacAes256SignBytes.bind(cmac), verify: cmac.cmacAes256VerifyBytes.bind(cmac) },
};

function expectInvalidKey(fn: () => unknown, label: string): void {
  let caught: unknown;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  expect(isCasError(caught, CasErrorCode.InvalidKey), `${label}: expected CAS_INVALID_KEY`).toBe(true);
}

// Same dispatch as cas-lib's tests/wycheproof.rs aes_cmac_vectors: 128- and
// 256-bit groups run against the matching wrapper, 192-bit groups are skipped
// (no AES-192 CMAC), and every other key size must be rejected with
// CAS_INVALID_KEY by both. The SDK always emits the full 16-byte tag, so a
// group with a shorter tagSize is compared on the leading bytes and verify runs
// only for full-length tags.
test.describe("Wycheproof AES-CMAC vectors", () => {
  test("tag computation and verification match Wycheproof expectations", () => {
    const file = loadWycheproof<MacTestGroup>("aes_cmac_test.json");
    let run = 0;
    let skipped = 0;
    let emptyMessageVectors = 0;

    for (const group of file.testGroups) {
      const tagBytes = group.tagSize / 8;
      const mac = byKeySize[group.keySize];

      for (const vector of group.tests) {
        const label = `tcId ${vector.tcId} (${vector.comment})`;
        const key = hexToBytes(vector.key);
        const message = hexToBytes(vector.msg);
        const tag = hexToBytes(vector.tag);

        if (group.keySize === 192) {
          skipped++;
          continue;
        }
        run++;

        if (!mac) {
          expect(vector.result, label).toBe("invalid");
          for (const other of Object.values(byKeySize)) {
            expectInvalidKey(() => other.sign(key, message), label);
            expectInvalidKey(() => other.verify(key, message, tag), label);
          }
          continue;
        }

        if (message.length === 0) {
          emptyMessageVectors++;
        }
        const computed = mac.sign(key, message);
        expect(computed.length, label).toBe(16);
        const prefix = bytesToHex(computed.slice(0, tagBytes));
        if (vector.result === "valid") {
          expect(prefix, `${label}: tag mismatch`).toBe(vector.tag);
        } else if (vector.result === "invalid") {
          expect(prefix, `${label}: invalid tag was reproduced`).not.toBe(vector.tag);
        }
        if (tagBytes === 16 && vector.result !== "acceptable") {
          expect(mac.verify(key, message, tag), `${label}: verify`).toBe(vector.result === "valid");
        }
      }
    }

    expect(run + skipped).toBe(file.numberOfTests);
    expect(skipped).toBeGreaterThan(0);
    expect(emptyMessageVectors).toBeGreaterThan(0);
  });
});
