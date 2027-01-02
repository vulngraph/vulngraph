import { expect, test } from "vitest";
import { readAttachments, withAttachments } from "./chatAttachments";

test("validates file types, UTF-8, count and byte limits without truncation", async () => {
  const good = new File(["a: 1\n"], "config.yaml", { type: "application/yaml" });
  const binary = new File([new Uint8Array([65, 0, 66])], "bad.txt", { type: "text/plain" });
  const image = new File(["text"], "image.png", { type: "image/png" });
  const large = new File(["x".repeat(65537)], "large.log", { type: "text/plain" });
  const invalid = new File([new Uint8Array([255])], "bad.log", { type: "text/plain" });
  const result = await readAttachments([good, binary, image, large, invalid], []);
  expect(result.attachments).toEqual([{ name: "config.yaml", size: 5, content: "a: 1\n" }]);
  expect(result.errors.join(" ")).toContain("Binary files aren't supported");
  expect(result.errors.join(" ")).toContain("64 KB per-file limit");
  expect(result.errors.join(" ")).toContain("UTF-8");
  const many = await readAttachments(Array.from({ length: 6 }, (_, i) => new File(["a"], `${i}.txt`)), []);
  expect(many.attachments).toHaveLength(5);
  expect(many.errors.join()).toContain("at most 5");
  const total = await readAttachments([new File(["x".repeat(60000)], "a.txt"), new File(["x".repeat(60000)], "b.txt"), new File(["x".repeat(5000)], "c.txt")], []);
  expect(total.attachments).toHaveLength(2);
  expect(total.errors.join()).toContain("120 KB");
});

test("formats attachments with exact content and escaped names", () => {
  expect(withAttachments("question", [{ name: 'a"<.txt', size: 3, content: "x\ny" }])).toBe('question\n\n<attached_file name="a&quot;&lt;.txt">\nx\ny\n</attached_file>');
});


test("accepts browser code MIME types by extension while checking bytes", async () => {
  const files = [new File(["let a = 1"], "a.js", { type: "application/javascript" }), new File(["echo hi"], "a.sh", { type: "application/x-sh" }), new File(["select 1"], "a.sql", { type: "application/sql" }), new File(["text"], "a.js", { type: "application/octet-stream" }), new File(["abc"], "bad.pdf", { type: "application/pdf" })];
  const result = await readAttachments(files, []);
  expect(result.attachments.map((a) => a.name)).toEqual(["a.js", "a.sh", "a.sql", "a.js"]);
  expect(result.errors).toHaveLength(1);
});
