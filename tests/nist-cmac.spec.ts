import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { CmacWrapper } from "../src-ts/message/cmac";
import { bytesToHex, hexToBytes, parseCavp } from "./helpers/cavp";

// CAVP cmactestvectors.zip, AES-128 and AES-256 (no AES-192 CMAC in cas-lib).
// Mlen and Tlen are in bytes, and an empty message is written as Msg = 00, so
// the message is the first Mlen bytes of Msg. Mac is the first Tlen bytes of the
// full 16-byte tag; the SDK never accepts a truncated tag. #183.
const cmac = new CmacWrapper();
const ciphers = [
  { name: "AES128", sign: cmac.cmacAes128SignBytes.bind(cmac), verify: cmac.cmacAes128VerifyBytes.bind(cmac) },
  { name: "AES256", sign: cmac.cmacAes256SignBytes.bind(cmac), verify: cmac.cmacAes256VerifyBytes.bind(cmac) },
] as const;

const load = (fileName: string) =>
  parseCavp(fs.readFileSync(path.join(__dirname, "data", "nist", fileName), "utf8"));
const message = (fields: Record<string, string>) => hexToBytes(fields.Msg).slice(0, Number(fields.Mlen));

test.describe("NIST CAVP CMAC", () => {
  for (const cipher of ciphers) {
    test(`CMACGen${cipher.name} matches the truncated tag`, () => {
      const records = load(`CMACGen${cipher.name}.rsp`);
      expect(records.length).toBe(96);
      let emptyMessages = 0;
      for (const { fields } of records) {
        const key = hexToBytes(fields.Key);
        const msg = message(fields);
        if (msg.length === 0) {
          emptyMessages++;
        }
        const tag = cipher.sign(key, msg);
        expect(tag.length).toBe(16);
        expect(bytesToHex(tag.slice(0, Number(fields.Tlen))), `Count with Key ${fields.Key}`).toBe(fields.Mac.toLowerCase());
        expect(cipher.verify(key, msg, tag)).toBe(true);
        expect(cipher.verify(key, msg, hexToBytes(fields.Mac))).toBe(false);
      }
      expect(emptyMessages).toBe(16);
    });

    test(`CMACVer${cipher.name} accepts exactly the passing tags`, () => {
      const records = load(`CMACVer${cipher.name}.rsp`);
      expect(records.length).toBe(240);
      expect(records.filter((record) => record.fields.Result.startsWith("P")).length).toBe(48);
      for (const { fields } of records) {
        const key = hexToBytes(fields.Key);
        const msg = message(fields);
        const pass = fields.Result.startsWith("P");
        const tlen = Number(fields.Tlen);
        const prefix = bytesToHex(cipher.sign(key, msg).slice(0, tlen));
        expect(prefix === fields.Mac.toLowerCase(), `Key ${fields.Key} Result ${fields.Result}`).toBe(pass);
        // Only a full 16-byte tag can verify; a truncated one never does.
        expect(cipher.verify(key, msg, hexToBytes(fields.Mac))).toBe(pass && tlen === 16);
      }
    });
  }
});
