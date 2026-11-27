import JSZip from "jszip";

const LIMITS = { file: 96 * 1024 * 1024, entries: 5000, expanded: 256 * 1024 * 1024, entry: 32 * 1024 * 1024 };

const RULES = [
  { id: "minecraft-token", title: "Minecraft session / credential access indicator", severity: "critical", patterns: [/getAccessToken/i, /MinecraftSession/i, /access[_-]?token/i, /mc[_-]?token/i] },
  { id: "process-execution", title: "Operating-system process execution API", severity: "high", patterns: [/java\/lang\/ProcessBuilder/, /java\/lang\/Runtime/, /Runtime\.exec/, /ProcessBuilder/] },
  { id: "dynamic-loading", title: "Dynamic class loading API", severity: "high", patterns: [/java\/net\/URLClassLoader/, /defineClass/, /loadClass/, /ClassLoader/] },
  { id: "crypto", title: "Cryptographic / encoded payload API", severity: "medium", patterns: [/javax\/crypto\/Cipher/, /SecretKeySpec/, /Base64\$Decoder/, /java\/util\/Base64/] },
  { id: "network", title: "Network communication API", severity: "medium", patterns: [/java\/net\/Socket/, /java\/net\/URL/, /HttpURLConnection/, /okhttp3/] },
  { id: "native", title: "Native library loading API", severity: "medium", patterns: [/System\.loadLibrary/, /System\.load\(/, /loadLibrary/] },
  { id: "filesystem", title: "Filesystem access API", severity: "low", patterns: [/java\/io\/File/, /java\/nio\/file/, /FileInputStream/, /FileOutputStream/] }
];

function parseConstantPool(buffer) {
  const view = new DataView(buffer);
  if (view.byteLength < 10 || view.getUint32(0) !== 0xcafebabe) throw new Error("Invalid Java class header");
  const count = view.getUint16(8);
  let offset = 10;
  const strings = [];
  for (let i = 1; i < count; i++) {
    if (offset >= view.byteLength) throw new Error("Truncated constant pool");
    const tag = view.getUint8(offset++);
    switch (tag) {
      case 1: {
        if (offset + 2 > view.byteLength) throw new Error("Truncated UTF-8 length");
        const length = view.getUint16(offset); offset += 2;
        if (offset + length > view.byteLength) throw new Error("Truncated UTF-8 constant");
        strings.push(new TextDecoder().decode(new Uint8Array(buffer, offset, length)));
        offset += length; break;
      }
      case 3: case 4: offset += 4; break;
      case 5: case 6: offset += 8; i++; break;
      case 7: case 8: case 16: case 19: case 20: offset += 2; break;
      case 9: case 10: case 11: case 12: case 17: case 18: offset += 4; break;
      case 15: offset += 3; break;
      default: throw new Error("Unknown constant-pool tag " + tag);
    }
    if (offset > view.byteLength) throw new Error("Invalid constant-pool bounds");
  }
  return strings;
}

function inspectText(text) {
  const findings = [];
  for (const rule of RULES) {
    const matches = rule.patterns.filter(pattern => pattern.test(text)).map(pattern => pattern.source);
    if (matches.length) findings.push({ id: rule.id, title: rule.title, severity: rule.severity, matches });
  }
  if (/javax\/crypto\/Cipher/.test(text) && /java\/util\/Base64/.test(text) && /URLClassLoader|defineClass|loadClass/.test(text)) {
    findings.push({ id: "encrypted-loader-combination", title: "Combined encrypted dynamic-loader indicators", severity: "critical", matches: ["Cipher + Base64 + dynamic class loading"] });
  }
  return findings;
}

function rank(level) {
  return ({ critical: 4, high: 3, medium: 2, low: 1 })[level] || 0;
}

export async function scanJar(file, onProgress = () => {}) {
  if (!file || !file.name.toLowerCase().endsWith(".jar")) throw new Error("Choose a Minecraft .jar file.");
  if (file.size > LIMITS.file) throw new Error("Maximum JAR size is 96 MB.");

  const zip = await JSZip.loadAsync(file, { checkCRC32: true, createFolders: false });
  const entries = Object.values(zip.files).filter(item => !item.dir);
  if (entries.length > LIMITS.entries) throw new Error("Archive contains too many entries.");

  let expanded = 0;
  for (const entry of entries) {
    const size = entry._data && Number.isFinite(entry._data.uncompressedSize) ? entry._data.uncompressedSize : 0;
    if (size > LIMITS.entry) throw new Error("An archive entry exceeds the 32 MB inspection limit.");
    expanded += size;
    if (expanded > LIMITS.expanded) throw new Error("Archive exceeds the 256 MB expanded-size limit.");
  }

  const findings = [];
  const metadata = { entries: entries.length, classes: 0, resources: 0, skipped: 0, errors: 0 };
  for (const entry of entries) {
    const path = entry.name;
    if (path.startsWith("/") || /^[a-z]:/i.test(path) || /(^|\/)\.\.(\/|$)/.test(path)) {
      findings.push({ path, id: "unsafe-archive-path", title: "Unsafe archive path", severity: "high", matches: ["Absolute or traversal path"] });
    }
  }

  const fabric = zip.file("fabric.mod.json");
  if (fabric) {
    try {
      const manifest = JSON.parse(await fabric.async("string"));
      if (!manifest.id || !manifest.version) findings.push({ path: "fabric.mod.json", id: "fabric-metadata", title: "Incomplete Fabric metadata", severity: "low", matches: ["Missing mod id or version"] });
    } catch {
      metadata.errors++;
      findings.push({ path: "fabric.mod.json", id: "invalid-fabric-json", title: "Invalid Fabric metadata JSON", severity: "medium", matches: ["Manifest could not be parsed"] });
    }
  }

  const candidates = entries.filter(entry => /\.(class|json|properties|txt|yml|yaml|cfg|xml|mf)$/i.test(entry.name));
  let readBytes = 0;
  for (let index = 0; index < candidates.length; index++) {
    const entry = candidates[index];
    onProgress({ current: index + 1, total: candidates.length, name: entry.name });
    try {
      const buffer = await entry.async("arraybuffer");
      readBytes += buffer.byteLength;
      if (readBytes > LIMITS.expanded) throw new Error("Inspection byte budget reached.");
      let strings;
      if (entry.name.endsWith(".class")) {
        metadata.classes++;
        strings = parseConstantPool(buffer);
      } else {
        metadata.resources++;
        strings = [new TextDecoder().decode(buffer)];
      }
      for (const finding of inspectText(strings.join("\n"))) findings.push({ path: entry.name, ...finding });
    } catch (error) {
      metadata.errors++; metadata.skipped++;
      findings.push({ path: entry.name, id: "inspection-error", title: "Entry could not be inspected", severity: "medium", matches: [error.message] });
    }
  }

  findings.sort((a, b) => rank(b.severity) - rank(a.severity));
  const counts = {
    critical: findings.filter(x => x.severity === "critical").length,
    high: findings.filter(x => x.severity === "high").length,
    medium: findings.filter(x => x.severity === "medium").length,
    low: findings.filter(x => x.severity === "low").length
  };
  return { zip, findings, metadata, counts, fileName: file.name, fileSize: file.size, scannedAt: new Date().toISOString() };
}

export async function sha256(blob) {
  const digest = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}
