import JSZip from "jszip";

const SIGNATURE_FILE = /^META-INF\/[^/]+\.(SF|RSA|DSA|EC)$/i;
const NEVER_REMOVE = new Set(["fabric.mod.json", "META-INF/MANIFEST.MF"]);

export async function rebuildJar(scan, approvedPaths) {
  if (!scan || !scan.zip) throw new Error("Scan a JAR before rebuilding.");
  if (!Array.isArray(approvedPaths) || approvedPaths.length === 0) throw new Error("Select at least one entry for quarantine.");

  const zip = scan.zip;
  const removed = [];
  for (const path of approvedPaths) {
    if (NEVER_REMOVE.has(path)) throw new Error("Protected archive metadata cannot be removed: " + path);
    if (!zip.file(path)) throw new Error("Entry not found: " + path);
    zip.remove(path);
    removed.push(path);
  }

  const signatures = [];
  for (const path of Object.keys(zip.files)) {
    if (SIGNATURE_FILE.test(path)) {
      zip.remove(path);
      signatures.push(path);
    }
  }

  const blob = await zip.generateAsync({
    type: "blob",
    mimeType: "application/java-archive",
    compression: "DEFLATE",
    compressionOptions: { level: 6 }
  });

  const reopened = await JSZip.loadAsync(blob, { checkCRC32: true });
  const remaining = new Set(Object.values(reopened.files).filter(x => !x.dir).map(x => x.name));
  if (removed.some(path => remaining.has(path))) throw new Error("Rebuilt archive verification failed.");
  return {
    blob, removed, signatures, remainingEntries: remaining.size,
    fabricMetadataPresent: remaining.has("fabric.mod.json"),
    verified: true,
    warning: "ZIP integrity was checked only. This does not prove malware-free status, Java compatibility, or successful mod startup."
  };
}
