# RustFS Console E2E Tests (Playwright)

Black-box browser E2E tests against a live RustFS Console instance (port `9001`).

## Covered flows
1. **Login**: Authenticate at `/rustfs/console/auth/login/` using `RUSTFS_ACCESS_KEY` / `RUSTFS_SECRET_KEY` (default `rustfs@test` / `rustfs@test`).
2. **Bucket & Object**: Create a bucket and upload an object through the Console UI.
3. **IAM**: Create an IAM user through `/rustfs/console/users/`.
4. **KMS**: Configure Local filesystem KMS (`/data/.kms`), start the KMS service, and create a KMS key through `/rustfs/console/sse/`.

## Local usage

Start RustFS with `docker-compose-simple.yml` from `rustfs/rustfs`:

```bash
RUSTFS_ACCESS_KEY=rustfs@test RUSTFS_SECRET_KEY=rustfs@test \
  docker compose -f docker-compose-simple.yml up -d
```

Run the Playwright suite:

```bash
cd console-e2e
npm install
npx playwright install --with-deps chromium
CONSOLE_URL=http://127.0.0.1:9001 \
RUSTFS_ACCESS_KEY=rustfs@test \
RUSTFS_SECRET_KEY=rustfs@test \
  npm test
```
