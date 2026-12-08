// File entries (decision 261208-130000-01): the page's commitment, wire form, limits and file-name
// rule against the vectors Go writes (internal/envset/files_test.go → test/vectors/envfiles.json).
import { describe, expect, test } from "bun:test";
import vectors from "../../test/vectors/envfiles.json";
import { checkEntries, editCommitment, entryFromWire, entryWire, isFile, keyFromFileName, MAX_FILE_BYTES, MAX_KEYS, MAX_SET_BYTES, MAX_TOTAL_BYTES, MAX_VALUE_BYTES, suggestFileName, validFileName, type Entry } from "../src/vault";

const salt = (s: string) => Uint8Array.from(atob(s), (x) => x.charCodeAt(0));

describe("file entries: vectors shared with Go", () => {
  test("edit commitments, with and without files", async () => {
    expect(vectors.commitments.length).toBeGreaterThan(2);
    for (const c of vectors.commitments) {
      const entries = (c.edit.entries as unknown[]).map(entryFromWire);
      const edit = { operation: c.edit.operation as "merge" | "import" | "put", entries, remove: (c.edit as { remove?: string[] }).remove ?? [], salt: salt(c.edit.salt) };
      const b = { org: c.Org, service: c.Service, set: c.Set, revision: c.Revision };
      expect({ op: edit.operation, commitment: await editCommitment(edit, b) }).toEqual({ op: edit.operation, commitment: c.commitment });
      // Changing a file's name or turning it into text changes the commitment.
      const f = entries.find(isFile);
      if (f) {
        const renamed = entries.map((e) => (e === f ? { ...f, file: f.file + "x" } : e));
        expect(await editCommitment({ ...edit, entries: renamed }, b)).not.toBe(c.commitment);
      }
    }
  });
  test("the wire form: text as {name,value}, a file as {name,file,data} with canonical base64", () => {
    for (const w of vectors.wire) expect(entryWire(entryFromWire(w))).toEqual(w as never);
    const file = entryFromWire(vectors.wire[1]);
    expect(isFile(file) && Array.from(file.bytes)).toEqual([0, 1, 2, 255, 254, 10, 0]);
    expect(Object.keys(entryWire(file))).toEqual(["name", "file", "data"]);
    for (const bad of [
      { name: "A", file: "a.bin", data: "AAEC//4KAA" }, // no padding: not canonical
      { name: "A", file: "a.bin", data: "AAEC//4KAA==\n" },
      { name: "A", file: "a.bin", data: "AAEC_-4KAA==" }, // URL alphabet
      { name: "A", file: "a.bin", data: "" }, // empty file
      { name: "A", file: "a.bin", data: "AAEC//4KAA==", value: "" },
      { name: "A", file: "../a", data: "AAEC//4KAA==" },
      { name: "A", file: "a.bin" },
      { name: "A", value: 1 },
      { name: "A", value: "x", data: "AA==" },
      { name: "A" },
    ])
      expect(() => entryFromWire(bad)).toThrow();
  });
  test("limits and the file-name rule are the broker's", () => {
    expect({ max_file_bytes: MAX_FILE_BYTES, max_keys: MAX_KEYS, max_set_bytes: MAX_TOTAL_BYTES, max_text_bytes: MAX_SET_BYTES, max_value_bytes: MAX_VALUE_BYTES }).toEqual(vectors.limits);
    for (const n of vectors.valid_file_names) expect({ n, ok: validFileName(n) }).toEqual({ n, ok: true });
    for (const n of vectors.invalid_file_names) expect({ n, ok: validFileName(n) }).toEqual({ n, ok: false });
  });
  test("checkEntries: file sizes, unique file names, the set total", () => {
    const file = (name: string, f: string, n: number): Entry => ({ name, file: f, bytes: new Uint8Array(n).fill(7) });
    expect(() => checkEntries([file("A_FILE", "a.bin", MAX_FILE_BYTES)])).not.toThrow();
    expect(() => checkEntries([file("A_FILE", "a.bin", MAX_FILE_BYTES + 1)])).toThrow("must hold 1 byte to 64 KiB");
    expect(() => checkEntries([file("A_FILE", "a.bin", 0)])).toThrow();
    expect(() => checkEntries([file("A_FILE", "a.bin", 1), file("B_FILE", "a.bin", 1)])).toThrow("duplicate file name for B_FILE");
    expect(() => checkEntries([file("A_FILE", ".env", 1)])).toThrow();
    // Four full files and change fit; a fifth byte over 256 KiB does not.
    const three = ["A", "B", "C"].map((x) => file(`${x}_FILE`, `${x.toLowerCase()}.bin`, MAX_FILE_BYTES));
    const used = three.reduce((n, e) => n + e.name.length + (e as { file: string }).file.length + MAX_FILE_BYTES, 0);
    const room = MAX_TOTAL_BYTES - used - "D_FILE".length - "d.bin".length;
    expect(() => checkEntries([...three, file("D_FILE", "d.bin", room)])).not.toThrow();
    expect(() => checkEntries([...three, file("D_FILE", "d.bin", room), { name: "X", value: "" }])).toThrow("more than 256 KiB");
    // Text keeps its own 24 KiB budget, which file bytes do not use.
    expect(() => checkEntries([file("A_FILE", "a.bin", MAX_FILE_BYTES), ...Array.from({ length: 3 }, (_, i) => ({ name: `T${i}`, value: "x".repeat(8000) }))])).not.toThrow();
    expect(() => checkEntries(Array.from({ length: 4 }, (_, i) => ({ name: `T${i}`, value: "x".repeat(8000) })))).toThrow("environment too large");
  });
  test("names proposed from a chosen file", () => {
    expect(keyFromFileName("cert.pem")).toBe("CERT_PEM");
    expect(keyFromFileName("service-account.json")).toBe("SERVICE_ACCOUNT_JSON");
    expect(keyFromFileName("1password.csv")).toBe("FILE_1PASSWORD_CSV");
    expect(keyFromFileName(".kube config")).toBe("KUBE_CONFIG");
    expect(keyFromFileName("ünïcode")).toBe("N_CODE");
    expect(keyFromFileName("x".repeat(100))).toHaveLength(64);
    expect(suggestFileName("cert.pem")).toBe("cert.pem");
    expect(suggestFileName("my cert (1).pem")).toBe("my_cert_1_.pem");
    expect(suggestFileName(".env")).toBe("env");
    expect(validFileName(suggestFileName("ä"))).toBe(true);
  });
});
