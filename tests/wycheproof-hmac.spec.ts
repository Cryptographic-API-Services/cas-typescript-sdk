import { expect, test } from "@playwright/test";
import { HmacWrapper } from "../src-ts/message/hmac";
import {
  MacTestGroup,
  bytesToHex,
  hexToBytes,
  loadWycheproof,
} from "./helpers/wycheproof";

type Sign = (key: Uint8Array, message: Uint8Array) => Uint8Array;
type Verify = (key: Uint8Array, message: Uint8Array, tag: Uint8Array) => boolean;

type HmacSuite = {
  name: string;
  fileName: string;
  fullTagBytes: number;
  wrapperSign: Sign;
  wrapperVerify: Verify;
};

const hmac = new HmacWrapper();

const suites: HmacSuite[] = [
  {
    name: "HMAC-SHA256",
    fileName: "hmac_sha256_test.json",
    fullTagBytes: 32,
    wrapperSign: hmac.hmacSha2256SignBytes.bind(hmac),
    wrapperVerify: hmac.hmacSha2256VerifyBytes.bind(hmac),
  },
  {
    name: "HMAC-SHA512",
    fileName: "hmac_sha512_test.json",
    fullTagBytes: 64,
    wrapperSign: hmac.hmacSha2512SignBytes.bind(hmac),
    wrapperVerify: hmac.hmacSha2512VerifyBytes.bind(hmac),
  },
  {
    name: "HMAC-SHA384",
    fileName: "hmac_sha384_test.json",
    fullTagBytes: 48,
    wrapperSign: hmac.hmacSha2384SignBytes.bind(hmac),
    wrapperVerify: hmac.hmacSha2384VerifyBytes.bind(hmac),
  },
  {
    name: "HMAC-SHA3-256",
    fileName: "hmac_sha3_256_test.json",
    fullTagBytes: 32,
    wrapperSign: hmac.hmacSha3256SignBytes.bind(hmac),
    wrapperVerify: hmac.hmacSha3256VerifyBytes.bind(hmac),
  },
  {
    name: "HMAC-SHA3-384",
    fileName: "hmac_sha3_384_test.json",
    fullTagBytes: 48,
    wrapperSign: hmac.hmacSha3384SignBytes.bind(hmac),
    wrapperVerify: hmac.hmacSha3384VerifyBytes.bind(hmac),
  },
  {
    name: "HMAC-SHA3-512",
    fileName: "hmac_sha3_512_test.json",
    fullTagBytes: 64,
    wrapperSign: hmac.hmacSha3512SignBytes.bind(hmac),
    wrapperVerify: hmac.hmacSha3512VerifyBytes.bind(hmac),
  },
];

for (const suite of suites) {
  test.describe(`Wycheproof ${suite.name} vectors`, () => {
    test("tag computation matches Wycheproof expectations", () => {
      const file = loadWycheproof<MacTestGroup>(suite.fileName);

      let vectorsRun = 0;
      let emptyMessageVectors = 0;

      for (const group of file.testGroups) {
        const tagBytes = group.tagSize / 8;

        for (const vector of group.tests) {
          const label = `tcId ${vector.tcId} (${vector.comment})`;
          const key = hexToBytes(vector.key);
          const message = hexToBytes(vector.msg);
          vectorsRun++;

          // Every vector, including the empty-message ones, runs through
          // HmacWrapper: it accepts an empty message.
          if (message.length === 0) {
            emptyMessageVectors++;
          }
          const sign = suite.wrapperSign;
          const verify = suite.wrapperVerify;

          // The SDK always emits the full-length tag; Wycheproof groups with
          // a shorter tagSize expect a truncated comparison.
          const computedTag = bytesToHex(sign(key, message).slice(0, tagBytes));
          const isFullTag = tagBytes === suite.fullTagBytes;

          if (vector.result === "valid") {
            expect(computedTag, `${label}: tag mismatch`).toBe(vector.tag);

            if (isFullTag) {
              expect(
                verify(key, message, hexToBytes(vector.tag)),
                `${label}: verify rejected a valid tag`,
              ).toBe(true);
            }
          } else {
            expect(computedTag, `${label}: invalid tag was reproduced`).not.toBe(
              vector.tag,
            );

            if (isFullTag) {
              expect(
                verify(key, message, hexToBytes(vector.tag)),
                `${label}: verify accepted an invalid tag`,
              ).toBe(false);
            }
          }
        }
      }

      expect(vectorsRun).toBe(file.numberOfTests);
      // Proves the empty-message path was exercised through the wrapper.
      expect(emptyMessageVectors).toBeGreaterThan(0);
    });
  });
}
