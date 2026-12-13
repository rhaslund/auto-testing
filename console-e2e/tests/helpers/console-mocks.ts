import { Page, Route } from "@playwright/test";

type Json = Record<string, unknown>;

const ADMIN = "/rustfs/admin/v3";
const ADMIN_GLOB = `**${ADMIN}`;

async function fulfillJson(route: Route, status: number, body: unknown): Promise<void> {
  await route.fulfill({
    status,
    contentType: "application/json",
    body: JSON.stringify(body),
  });
}

export interface SiteReplicationSite {
  endpoint: string;
  name: string;
  deploymentID: string;
  sync: "enable" | "disable";
  "replicate-ilm-expiry": boolean;
  objectNamingMode: string;
  defaultbandwidth: { bandwidthLimitPerBucket: number; set: boolean };
  skipTlsVerify: boolean;
  caCertPem: string;
}

export function remoteSite(overrides: Partial<SiteReplicationSite> = {}): SiteReplicationSite {
  return {
    endpoint: "http://127.0.0.1:9100",
    name: "remote-site",
    deploymentID: "deploy-remote",
    sync: "enable",
    "replicate-ilm-expiry": true,
    objectNamingMode: "path",
    defaultbandwidth: { bandwidthLimitPerBucket: 104_857_600, set: true },
    skipTlsVerify: false,
    caCertPem: "",
    ...overrides,
  };
}

export function localSite(overrides: Partial<SiteReplicationSite> = {}): SiteReplicationSite {
  return {
    endpoint: "http://127.0.0.1:9000",
    name: "local-site",
    deploymentID: "deploy-local",
    sync: "enable",
    "replicate-ilm-expiry": true,
    objectNamingMode: "path",
    defaultbandwidth: { bandwidthLimitPerBucket: 0, set: false },
    skipTlsVerify: false,
    caCertPem: "",
    ...overrides,
  };
}

export function siteReplicationStatus(): Json {
  return {
    enabled: true,
    MaxBuckets: 25,
    MaxUsers: 10,
    MaxGroups: 4,
    MaxPolicies: 6,
    MaxILMExpiryRules: 3,
    Sites: {},
    StatsSummary: {},
    PeerStates: {},
    PeerErrors: {},
    Metrics: {
      activeWorkers: { curr: 1, avg: 1, max: 2 },
      replicaSize: 1_048_576,
      replicaCount: 12,
      queued: { curr: { count: 0, bytes: 0 }, avg: { count: 0, bytes: 0 }, max: { count: 0, bytes: 0 } },
      replMetrics: {},
    },
    BucketStats: {},
    PolicyStats: {},
    UserStats: {},
    GroupStats: {},
    ILMExpiryStats: {},
  };
}

export interface SiteReplicationMockState {
  info: Json;
  addPayloads: unknown[];
  addQueries: string[];
  editPayloads: unknown[];
  editQueries: string[];
  removePayloads: unknown[];
  resyncUrls: string[];
}

export async function mockSiteReplication(
  page: Page,
  options: { enabled: boolean; sites?: SiteReplicationSite[]; systemDeploymentId?: string },
): Promise<SiteReplicationMockState> {
  const sites = options.sites ?? [];
  const state: SiteReplicationMockState = {
    info: {
      enabled: options.enabled,
      name: "local-site",
      serviceAccountAccessKey: "site-repl-sa",
      sites,
    },
    addPayloads: [],
    addQueries: [],
    editPayloads: [],
    editQueries: [],
    removePayloads: [],
    resyncUrls: [],
  };

  await page.route(`${ADMIN_GLOB}/info`, (route) =>
    fulfillJson(route, 200, { info: { deploymentID: options.systemDeploymentId ?? "deploy-local" } }),
  );
  await page.route(`${ADMIN_GLOB}/site-replication/info`, (route) => fulfillJson(route, 200, state.info));
  await page.route(`${ADMIN_GLOB}/site-replication/status**`, (route) =>
    fulfillJson(route, 200, siteReplicationStatus()),
  );
  await page.route(`${ADMIN_GLOB}/site-replication/add**`, async (route) => {
    state.addPayloads.push(route.request().postDataJSON());
    state.addQueries.push(new URL(route.request().url()).search);
    await fulfillJson(route, 200, { success: true, status: "Site replication configuration saved" });
  });
  await page.route(`${ADMIN_GLOB}/site-replication/edit**`, async (route) => {
    state.editPayloads.push(route.request().postDataJSON() ?? {});
    state.editQueries.push(new URL(route.request().url()).search);
    await fulfillJson(route, 200, { success: true, status: "Save Success" });
  });
  await page.route(`${ADMIN_GLOB}/site-replication/remove`, async (route) => {
    state.removePayloads.push(route.request().postDataJSON());
    await fulfillJson(route, 200, { status: "Delete Success" });
  });
  await page.route(`${ADMIN_GLOB}/site-replication/resync/op**`, async (route) => {
    state.resyncUrls.push(route.request().url());
    await fulfillJson(route, 200, { op: "start", id: "resync-001", status: "success", buckets: [] });
  });

  return state;
}

export function tierStats(tiers: Json[] = []): Json {
  return {
    contractVersion: 1,
    inventory: { status: "accounted", updatedAt: "2026-01-01T00:00:00Z" },
    activity: { status: "complete", nodesReporting: 1, nodesExpected: 1, unavailableNodes: [] },
    tiers: tiers.map((tier) => {
      const config = (tier.s3 ?? tier.gcs) as Json | undefined;
      return {
        name: config?.name ?? "",
        type: tier.type,
        inventory: { totalSize: 1024, numObjects: 2, numVersions: 2 },
        transitionsLast24h: { totalSize: 512, numObjects: 1, numVersions: 1 },
      };
    }),
  };
}

export interface TierMockState {
  listHits: number;
  createPayloads: unknown[];
  createQueries: string[];
  updatePayloads: unknown[];
  updateUrls: string[];
  deleteUrls: string[];
}

export async function mockTiers(
  page: Page,
  options: { tiers: Json[]; createStatus?: number; createBody?: Json },
): Promise<TierMockState> {
  const state: TierMockState = {
    listHits: 0,
    createPayloads: [],
    createQueries: [],
    updatePayloads: [],
    updateUrls: [],
    deleteUrls: [],
  };

  await page.route(/\/rustfs\/admin\/v3\/tier$/, async (route) => {
    if (route.request().method() !== "GET") {
      await route.fallback();
      return;
    }
    state.listHits += 1;
    await fulfillJson(route, 200, options.tiers);
  });
  await page.route(/\/rustfs\/admin\/v3\/tier-stats$/, (route) => fulfillJson(route, 200, tierStats(options.tiers)));
  await page.route(/\/rustfs\/admin\/v3\/tier\?force=false$/, async (route) => {
    state.createPayloads.push(route.request().postDataJSON());
    state.createQueries.push(new URL(route.request().url()).search);
    if (options.createStatus && options.createStatus >= 400) {
      await fulfillJson(route, options.createStatus, options.createBody ?? { message: "Create Failed" });
      return;
    }
    await fulfillJson(route, 200, {});
  });
  await page.route(/\/rustfs\/admin\/v3\/tier\/[^/?]+(?:\?.*)?$/, async (route) => {
    const method = route.request().method();
    if (method === "DELETE") {
      state.deleteUrls.push(route.request().url());
      await fulfillJson(route, 200, {});
      return;
    }
    if (method === "POST") {
      state.updatePayloads.push(route.request().postDataJSON());
      state.updateUrls.push(route.request().url());
      await fulfillJson(route, 200, {});
      return;
    }
    await route.fallback();
  });

  return state;
}

export interface TableIdentifier {
  namespace: string[];
  name: string;
}

export interface TableCatalogMockState {
  bucketListCalls: number;
  bucketEnabled: boolean;
  enableCalls: number;
  disableCalls: number;
  namespacePayloads: unknown[];
  tablePayloads: unknown[];
  viewPayloads: unknown[];
  droppedTables: string[];
  namespaces: string[][];
  tables: TableIdentifier[];
  views: TableIdentifier[];
}

export function listBucketsXml(bucketNames: string[]): string {
  const buckets = bucketNames
    .map(
      (name) =>
        `<Bucket><Name>${escapeXml(name)}</Name><CreationDate>2026-01-01T00:00:00.000Z</CreationDate></Bucket>`,
    )
    .join("");
  return `<?xml version="1.0" encoding="UTF-8"?><ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>e2e</ID><DisplayName>e2e</DisplayName></Owner><Buckets>${buckets}</Buckets></ListAllMyBucketsResult>`;
}

function escapeXml(value: string): string {
  return value.replace(/[<>&'"]/g, (character) => {
    const entities: Record<string, string> = { "<": "&lt;", ">": "&gt;", "&": "&amp;", "'": "&apos;", '"': "&quot;" };
    return entities[character] ?? character;
  });
}

function tableBucketInfo(bucket: string, enabled: boolean): Json {
  return {
    "table-bucket": bucket,
    enabled,
    "disable-supported": true,
    "catalog-type": "rest",
    warehouse: bucket,
    "warehouse-location": `s3://${bucket}/`,
    "catalog-uri": `s3://${bucket}/`,
    "credential-vending": "supported",
  };
}

export async function mockTableCatalog(
  page: Page,
  options: {
    bucketNames: string[];
    bucketEnabled?: boolean;
    namespaces?: string[][];
    tables?: TableIdentifier[];
    views?: TableIdentifier[];
    configError?: string;
  },
): Promise<TableCatalogMockState> {
  const state: TableCatalogMockState = {
    bucketListCalls: 0,
    bucketEnabled: options.bucketEnabled ?? true,
    enableCalls: 0,
    disableCalls: 0,
    namespacePayloads: [],
    tablePayloads: [],
    viewPayloads: [],
    droppedTables: [],
    namespaces: options.namespaces ?? [],
    tables: options.tables ?? [],
    views: options.views ?? [],
  };

  await page.route(
    (url) => url.searchParams.get("x-id") === "ListBuckets",
    async (route) => {
      state.bucketListCalls += 1;
      await route.fulfill({
        status: 200,
        contentType: "application/xml",
        body: listBucketsXml(options.bucketNames),
      });
    },
  );

  await page.route(
    (url) => url.pathname.startsWith("/iceberg/v1/") || url.pathname === "/iceberg/v1",
    async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const segments = url.pathname.split("/").filter(Boolean).slice(2);
      const method = request.method();

      if (segments[0] === "config") {
        if (options.configError) {
          await fulfillJson(route, 500, { message: options.configError });
        } else {
          await fulfillJson(route, 200, { defaults: {}, overrides: {}, endpoints: [], admin_discovery: {} });
        }
        return;
      }

      if (segments[0] === "buckets" && segments.length === 2) {
        const bucket = decodeURIComponent(segments[1]);
        if (method === "PUT") {
          state.enableCalls += 1;
          state.bucketEnabled = true;
        } else if (method === "DELETE") {
          state.disableCalls += 1;
          state.bucketEnabled = false;
        }
        await fulfillJson(route, 200, tableBucketInfo(bucket, state.bucketEnabled));
        return;
      }

      const bucket = decodeURIComponent(segments[0] ?? "");
      const resource = segments[1];

      if (resource === "namespaces") {
        if (segments.length === 2) {
          if (method === "POST") {
            const payload = request.postDataJSON() as { namespace?: string[] };
            const namespace = Array.isArray(payload.namespace) ? payload.namespace : [];
            state.namespacePayloads.push(payload);
            if (namespace.length) state.namespaces.push(namespace);
            await fulfillJson(route, 200, { namespace, properties: {} });
          } else {
            await fulfillJson(route, 200, { namespaces: state.namespaces });
          }
          return;
        }

        const namespace = decodeURIComponent(segments[2]);
        if (segments[3] === "tables") {
          if (segments.length === 6 && segments[5] === "refs") {
            await fulfillJson(route, 200, {
              "table-bucket": bucket,
              namespace,
              table: decodeURIComponent(segments[4]),
              "current-metadata-location": "",
              refs: {},
            });
            return;
          }

          if (segments.length === 5) {
            const table = decodeURIComponent(segments[4]);
            if (method === "DELETE") {
              state.droppedTables.push(`${namespace}.${table}`);
              state.tables = state.tables.filter(
                (item) => !(item.namespace.join(".") === namespace && item.name === table),
              );
              await fulfillJson(route, 200, {});
              return;
            }
            await fulfillJson(route, 200, {
              "metadata-location": "",
              metadata: {},
              config: {},
            });
            return;
          }

          if (method === "POST") {
            const payload = request.postDataJSON() as Json;
            state.tablePayloads.push(payload);
            const name = typeof payload.name === "string" ? payload.name : "";
            state.tables.push({ namespace: namespace.split("."), name });
            await fulfillJson(route, 200, { "metadata-location": "", metadata: {}, config: {} });
            return;
          }

          await fulfillJson(route, 200, { identifiers: state.tables });
          return;
        }

        if (segments[3] === "views") {
          if (method === "POST") {
            const payload = request.postDataJSON() as Json;
            state.viewPayloads.push(payload);
            const name = typeof payload.name === "string" ? payload.name : "";
            state.views.push({ namespace: namespace.split("."), name });
            await fulfillJson(route, 200, { "metadata-location": "", metadata: {}, config: {} });
            return;
          }
          await fulfillJson(route, 200, { identifiers: state.views });
          return;
        }

        await fulfillJson(route, 200, { namespace: namespace.split("."), properties: {} });
        return;
      }

      await fulfillJson(route, 404, { message: `Unmocked table catalog route: ${url.pathname}` });
    },
  );

  return state;
}
