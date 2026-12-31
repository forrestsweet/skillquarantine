import { buildManifest } from "./manifest.mjs";
import { ingestSource } from "./source.mjs";
import { storeManifest } from "./store.mjs";

export async function examineSource(sourceValue, options = {}, env = process.env) {
  const ingested = await ingestSource(sourceValue, options);
  const manifest = buildManifest(ingested.source, ingested.files);
  await storeManifest(manifest, ingested.files, env);
  return { manifest, files: ingested.files };
}
