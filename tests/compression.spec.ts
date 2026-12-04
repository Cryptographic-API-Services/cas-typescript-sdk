import { test, expect } from "@playwright/test";
import { ZTSDWrapper } from "../src-ts/compression";

test("Compress and Decompress with ZTSD", () => {
    const ztsdWrapper = new ZTSDWrapper();
    const originalData: string = "This is some data to compress and decompress using ZTSD. Lets continue to increase the size of it, testing 1234";
    const encoder = new TextEncoder();
    const originalBytes: Uint8Array = encoder.encode(originalData);
    const compressionLevel: number = 10; // Choose a compression level between -22 and 22

    // Compress the data
    const compressedData: Uint8Array = ztsdWrapper.compress(originalBytes, compressionLevel);
    expect(compressedData).toBeDefined();
    expect(compressedData.length).toBeLessThan(originalBytes.length);

    // Decompress the data
    const decompressedData: Uint8Array = ztsdWrapper.decompress(compressedData);
    expect(decompressedData).toBeDefined();
    expect(decompressedData.length).toEqual(originalBytes.length);
    const decoder = new TextDecoder();
    const decompressedString: string = decoder.decode(new Uint8Array(decompressedData));
    expect(decompressedString).toEqual(originalData);
});

test("Compress with invalid level should throw error", () => {
    const ztsdWrapper = new ZTSDWrapper();
    const data: string = "This is some data to compress and decompress using ZTSD. Lets continue to increase the size of it, testing 1234";
    const encoder = new TextEncoder();
    const bytes: Uint8Array = encoder.encode(data);
    const invalidLevel: number = 30; // Invalid compression level
    expect(() => ztsdWrapper.compress(bytes, invalidLevel)).toThrowError("Compression level must be between -22 and 22.");
});

test("Decompress with empty data should throw error", () => {
    const ztsdWrapper = new ZTSDWrapper();
    expect(() => ztsdWrapper.decompress(new Uint8Array(0))).toThrowError("Data to decompress cannot be null or empty.");
});

const MIB = 1024 * 1024;
const LIMIT_ERROR = "decompressed output exceeds the size limit";

test("Decompress over the 64 MiB default limit throws unless maxOutputSize allows it", () => {
    const ztsdWrapper = new ZTSDWrapper();
    const size = 65 * MIB;
    const compressedData = ztsdWrapper.compress(Buffer.alloc(size), 3);
    expect(compressedData.length).toBeLessThan(MIB);

    expect(() => ztsdWrapper.decompress(compressedData)).toThrowError(LIMIT_ERROR);

    const decompressedData = ztsdWrapper.decompress(compressedData, 70 * MIB);
    expect(decompressedData.length).toEqual(size);
    expect(decompressedData.every((byte) => byte === 0)).toBe(true);
});

test("Decompress with maxOutputSize below the real output throws", () => {
    const ztsdWrapper = new ZTSDWrapper();
    const originalBytes = new TextEncoder().encode("This is some data to compress and decompress using ZTSD.");
    const compressedData = ztsdWrapper.compress(originalBytes, 3);
    expect(() => ztsdWrapper.decompress(compressedData, originalBytes.length - 1)).toThrowError(LIMIT_ERROR);
    expect(ztsdWrapper.decompress(compressedData, originalBytes.length)).toEqual(originalBytes);
});

test("Decompress with an invalid maxOutputSize throws", () => {
    const ztsdWrapper = new ZTSDWrapper();
    const compressedData = ztsdWrapper.compress(Uint8Array.of(1, 2, 3, 4), 3);
    for (const maxOutputSize of [0, -1, 1.5, NaN, Infinity]) {
        expect(() => ztsdWrapper.decompress(compressedData, maxOutputSize)).toThrowError("Max output size must be a positive integer.");
    }
});