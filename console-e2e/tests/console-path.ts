export const CONSOLE_BASE_PATH = (process.env.CONSOLE_BASE_PATH || "/rustfs/console").replace(/\/+$/, "");

export function consolePath(subpath: string): string {
  const clean = subpath.replace(/^\/+/, "");
  return clean ? `${CONSOLE_BASE_PATH}/${clean}` : `${CONSOLE_BASE_PATH}/`;
}
