import { Blake2Wrapper, CmacWrapper, HkdfWrapper, HmacWrapper, SHA2Wrapper, SHAWrapper } from "cas-typescript-sdk";
import { formatSize, ONE_KIB, ONE_MIB, randomBytes } from "../payloads";
import { Categories, defineSuite, expectTrue } from "../registry";

const sizes = { name: "size", values: [ONE_KIB, ONE_MIB], format: formatSize };

const sha3 = new SHAWrapper();
const sha2 = new SHA2Wrapper();
const blake2 = new Blake2Wrapper();
const hmac = new HmacWrapper();
const cmac = new CmacWrapper();
const hkdf = new HkdfWrapper();

export const hasherBenchmarks = defineSuite({
  name: "HasherBenchmarks",
  categories: [Categories.Hashing],
  params: sizes,
  setup: (size: number) => ({ data: randomBytes(size) }),
  benchmarks: [
    { name: "Sha3_256", fn: (c) => sha3.hash256(c.data) },
    { name: "Sha3_512", fn: (c) => sha3.hash512(c.data) },
    { name: "Sha256", fn: (c) => sha2.hash256(c.data) },
    { name: "Sha512", fn: (c) => sha2.hash512(c.data) },
    { name: "Blake2s_256", fn: (c) => blake2.hash256(c.data) },
    { name: "Blake2b_512", fn: (c) => blake2.hash512(c.data) },
  ],
});

export const hmacBenchmarks = defineSuite({
  name: "HmacBenchmarks",
  categories: [Categories.Hashing],
  params: sizes,
  setup: (size: number) => {
    const key = randomBytes(32, 7);
    const data = randomBytes(size);
    return {
      key,
      data,
      sha256Tag: hmac.hmacSha2256SignBytes(key, data),
      sha512Tag: hmac.hmacSha2512SignBytes(key, data),
      sha384Tag: hmac.hmacSha2384SignBytes(key, data),
      sha3_256Tag: hmac.hmacSha3256SignBytes(key, data),
      sha3_384Tag: hmac.hmacSha3384SignBytes(key, data),
      sha3_512Tag: hmac.hmacSha3512SignBytes(key, data),
    };
  },
  benchmarks: [
    { name: "HmacSha256Sign", fn: (c) => hmac.hmacSha2256SignBytes(c.key, c.data) },
    {
      name: "HmacSha256Verify",
      fn: (c) => expectTrue(hmac.hmacSha2256VerifyBytes(c.key, c.data, c.sha256Tag), "hmacSha2256VerifyBytes"),
    },
    { name: "HmacSha512Sign", fn: (c) => hmac.hmacSha2512SignBytes(c.key, c.data) },
    {
      name: "HmacSha512Verify",
      fn: (c) => expectTrue(hmac.hmacSha2512VerifyBytes(c.key, c.data, c.sha512Tag), "hmacSha2512VerifyBytes"),
    },
    { name: "HmacSha384Sign", fn: (c) => hmac.hmacSha2384SignBytes(c.key, c.data) },
    {
      name: "HmacSha384Verify",
      fn: (c) => expectTrue(hmac.hmacSha2384VerifyBytes(c.key, c.data, c.sha384Tag), "hmacSha2384VerifyBytes"),
    },
    { name: "HmacSha3_256Sign", fn: (c) => hmac.hmacSha3256SignBytes(c.key, c.data) },
    {
      name: "HmacSha3_256Verify",
      fn: (c) => expectTrue(hmac.hmacSha3256VerifyBytes(c.key, c.data, c.sha3_256Tag), "hmacSha3256VerifyBytes"),
    },
    { name: "HmacSha3_384Sign", fn: (c) => hmac.hmacSha3384SignBytes(c.key, c.data) },
    {
      name: "HmacSha3_384Verify",
      fn: (c) => expectTrue(hmac.hmacSha3384VerifyBytes(c.key, c.data, c.sha3_384Tag), "hmacSha3384VerifyBytes"),
    },
    { name: "HmacSha3_512Sign", fn: (c) => hmac.hmacSha3512SignBytes(c.key, c.data) },
    {
      name: "HmacSha3_512Verify",
      fn: (c) => expectTrue(hmac.hmacSha3512VerifyBytes(c.key, c.data, c.sha3_512Tag), "hmacSha3512VerifyBytes"),
    },
  ],
});

export const cmacBenchmarks = defineSuite({
  name: "CmacBenchmarks",
  categories: [Categories.Hashing],
  params: sizes,
  setup: (size: number) => {
    const key128 = randomBytes(16, 13);
    const key256 = randomBytes(32, 17);
    const data = randomBytes(size);
    return {
      key128,
      key256,
      data,
      aes128Tag: cmac.cmacAes128SignBytes(key128, data),
      aes256Tag: cmac.cmacAes256SignBytes(key256, data),
    };
  },
  benchmarks: [
    { name: "CmacAes128Sign", fn: (c) => cmac.cmacAes128SignBytes(c.key128, c.data) },
    {
      name: "CmacAes128Verify",
      fn: (c) => expectTrue(cmac.cmacAes128VerifyBytes(c.key128, c.data, c.aes128Tag), "cmacAes128VerifyBytes"),
    },
    { name: "CmacAes256Sign", fn: (c) => cmac.cmacAes256SignBytes(c.key256, c.data) },
    {
      name: "CmacAes256Verify",
      fn: (c) => expectTrue(cmac.cmacAes256VerifyBytes(c.key256, c.data, c.aes256Tag), "cmacAes256VerifyBytes"),
    },
  ],
});

export const hkdfBenchmarks = defineSuite({
  name: "HkdfBenchmarks",
  categories: [Categories.Hashing],
  setup: () => {
    const ikm = randomBytes(96, 11);
    const salt = randomBytes(64, 12);
    const info = randomBytes(32, 13);
    return { ikm, salt, info, prk256: hkdf.hkdfSha256Extract(salt, ikm), prk512: hkdf.hkdfSha512Extract(salt, ikm) };
  },
  benchmarks: [
    { name: "HkdfSha256Extract", fn: (c) => hkdf.hkdfSha256Extract(c.salt, c.ikm) },
    { name: "HkdfSha256Expand32", fn: (c) => hkdf.hkdfSha256Expand(c.prk256, c.info, 32) },
    { name: "HkdfSha256Derive32", fn: (c) => hkdf.hkdfSha256Derive(c.salt, c.ikm, c.info, 32) },
    { name: "HkdfSha512Extract", fn: (c) => hkdf.hkdfSha512Extract(c.salt, c.ikm) },
    { name: "HkdfSha512Expand32", fn: (c) => hkdf.hkdfSha512Expand(c.prk512, c.info, 32) },
    { name: "HkdfSha512Derive32", fn: (c) => hkdf.hkdfSha512Derive(c.salt, c.ikm, c.info, 32) },
  ],
});
