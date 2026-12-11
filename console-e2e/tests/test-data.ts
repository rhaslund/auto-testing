import { randomUUID } from "node:crypto";

export function createTestData() {
  const suffix = randomUUID().replace(/-/g, "").slice(0, 8);

  return {
    suffix,
    bucketName: `e2e-console-${suffix}`,
    objectFileName: `hello-${suffix}.txt`,
    iamUsername: `e2euser${suffix}`,
    iamPassword: `RustFS@E2E#${suffix}!`,
    kmsKeyName: `e2e-key-${suffix}`,
  };
}

export const kmsKeyDir = process.env.RUSTFS_KMS_KEY_DIR || "/data/.kms";
