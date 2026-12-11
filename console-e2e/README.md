# RustFS Console E2E Tests (Playwright)

Black-box browser E2E tests against a live RustFS Console instance (port `9001`).

## Covered flows

| Case ID | Coverage |
| --- | --- |
| `CONSOLE-BKT-001` | Create a bucket and upload an object |
| `CONSOLE-BKT-002` | Reject a bucket name shorter than three characters |
| `CONSOLE-BKT-003` | Create a bucket with versioning enabled and verify the setting |
| `P0-BKT-001` | Preserve bucket policy input after a failed save |
| `CONSOLE-IAM-001` | Create an IAM user |
| `P0-IAM-001` | Keep the user form open and report a policy-binding failure |
| `CONSOLE-KMS-001` | Configure Local KMS, start the service, and create a key |

All cases use the `@console` and `@environment:local` Playwright tags. Each test
logs in through a shared fixture and uses unique test data.

## Local usage

Start a disposable local RustFS instance with `docker-compose-simple.yml` from
the `rustfs/rustfs` checkout:

```bash
RUSTFS_ACCESS_KEY=rustfs@test RUSTFS_SECRET_KEY=rustfs@test \
  docker compose -f docker-compose-simple.yml up -d --wait
```

Run the Playwright suite:

```bash
cd console-e2e
npm ci
npx playwright install --with-deps chromium
CONSOLE_URL=http://127.0.0.1:9001 \
RUSTFS_ACCESS_KEY=rustfs@test \
RUSTFS_SECRET_KEY=rustfs@test \
RUSTFS_KMS_KEY_DIR=/data/.kms \
  npm test
```

The `Console E2E` GitHub Actions workflow runs on pull requests that change
`console-e2e/**` and on manual dispatch. It checks out `rustfs/rustfs` separately
to use its Compose file, runs against the local service, and uploads Playwright
reports and test results even when a test fails.
