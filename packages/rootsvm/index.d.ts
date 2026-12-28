/**
 * Returns true when `addr` is a valid Solana address: 32 to 44 Base58
 * characters that decode to exactly 32 bytes.
 */
export function isValidSolanaAddress(addr: unknown): boolean;

/**
 * Returns the RootSVM program report URL for a program address.
 * Throws a TypeError when `addr` is not a valid Solana address.
 */
export function programUrl(addr: string, baseUrl?: string): string;

/**
 * Returns the RootSVM token mint report URL for a mint address.
 * Throws a TypeError when `addr` is not a valid Solana address.
 */
export function mintUrl(addr: string, baseUrl?: string): string;

export interface AuditAddressOptions {
  /** RootSVM origin to query. Defaults to "https://rootsvm.com". */
  baseUrl?: string;
  /** Fetch implementation to use. Defaults to `globalThis.fetch`. */
  fetchImpl?: typeof fetch;
}

/**
 * Fetches the RootSVM audit report for a program or token mint address from
 * `${baseUrl}/api/audit?address=<addr>` and resolves to the parsed JSON response.
 * Throws a TypeError when `addr` is not a valid Solana address, and an Error
 * when the response status is not successful.
 */
export function auditAddress(addr: string, options?: AuditAddressOptions): Promise<unknown>;
