export interface ChatAttachment {
  name: string;
  size: number;
  content?: string;
}

const extensions = /\.(json|yaml|yml|tf|tfvars|hcl|log|txt|md|csv|xml|toml|sh|py|go|ts|tsx|js|sql|dockerfile|ini|conf|policy)$/i;
const binaryError = "Binary files aren't supported yet — attach text, JSON, YAML, Terraform, or log files.";

function readBytes(file: File): Promise<ArrayBuffer> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result as ArrayBuffer);
    reader.onerror = () => reject(new Error(`Could not read ${file.name}.`));
    reader.readAsArrayBuffer(file);
  });
}

export async function readAttachments(files: File[], current: ChatAttachment[]): Promise<{ attachments: ChatAttachment[]; errors: string[] }> {
  const attachments = [...current];
  const errors: string[] = [];
  for (const file of files) {
    if (attachments.length >= 5) { errors.push("A message can have at most 5 files."); continue; }
    if (file.size > 64 * 1024) { errors.push(`${file.name} exceeds the 64 KB per-file limit.`); continue; }
    if (attachments.reduce((sum, a) => sum + a.size, 0) + file.size > 120 * 1024) { errors.push(`${file.name} exceeds the 120 KB total attachment limit.`); continue; }
    const mime = file.type.toLowerCase().split(";")[0];
    const supportedName = extensions.test(file.name) || file.name.toLowerCase() === "dockerfile";
    const binaryMime = /^(image|audio|video|font)\//.test(mime) || ["application/pdf", "application/zip", "application/octet-stream"].includes(mime);
    if ((!supportedName && (binaryMime || !mime.startsWith("text/"))) || (!mime && !supportedName)) {
      errors.push(binaryError); continue;
    }
    try {
      const bytes = new Uint8Array(await readBytes(file));
      if (bytes.includes(0)) { errors.push(binaryError); continue; }
      const content = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
      attachments.push({ name: file.name, size: file.size, content });
    } catch {
      errors.push(`${file.name} could not be read as UTF-8 text.`);
    }
  }
  return { attachments, errors };
}

export function attachmentSize(size: number): string {
  return size < 1024 ? `${size} B` : `${(size / 1024).toFixed(1)} KB`;
}

export function withAttachments(content: string, attachments: ChatAttachment[] = []): string {
  return content + attachments.map((a) => `\n\n<attached_file name="${a.name.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\n/g, "&#10;").replace(/\r/g, "&#13;")}">\n${a.content ?? "[Attachment content unavailable after reload]"}\n</attached_file>`).join("");
}
