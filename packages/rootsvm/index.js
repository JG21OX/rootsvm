// RootSVM helpers for Solana program and token mint addresses and the RootSVM audit API.

const DEFAULT_BASE_URL = "https://rootsvm.com";
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_ADDRESS_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

function base58DecodedLength(str) {
  const bytes = [0];
  for (let i = 0; i < str.length; i++) {
    let carry = BASE58_ALPHABET.indexOf(str[i]);
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  let leadingZeros = 0;
  while (leadingZeros < str.length && str[leadingZeros] === "1") leadingZeros++;
  const significant = bytes.length === 1 && bytes[0] === 0 ? 0 : bytes.length;
  return leadingZeros + significant;
}

/**
 * Returns true when `addr` is a valid Solana address: 32 to 44 Base58
 * characters that decode to exactly 32 bytes.
 */
export function isValidSolanaAddress(addr) {
  if (typeof addr !== "string" || !BASE58_ADDRESS_RE.test(addr)) return false;
  return base58DecodedLength(addr) === 32;
}

function normalizeBaseUrl(baseUrl) {
  if (typeof baseUrl !== "string" || baseUrl.trim() === "") {
    throw new TypeError("baseUrl must be a non-empty string");
  }
  let url;
  try {
    url = new URL(baseUrl);
  } catch {
    throw new TypeError(`Invalid baseUrl: ${baseUrl}`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new TypeError(`Invalid baseUrl protocol: ${url.protocol}`);
  }
  return baseUrl.replace(/\/+$/, "");
}

function checkedAddress(addr) {
  if (!isValidSolanaAddress(addr)) {
    throw new TypeError("Invalid Solana address: expected 32 to 44 Base58 characters decoding to 32 bytes");
  }
  return addr;
}

/**
 * Returns the RootSVM program report URL for a program address.
 */
export function programUrl(addr, baseUrl = DEFAULT_BASE_URL) {
  return `${normalizeBaseUrl(baseUrl)}/program/${checkedAddress(addr)}`;
}

/**
 * Returns the RootSVM token mint report URL for a mint address.
 */
export function mintUrl(addr, baseUrl = DEFAULT_BASE_URL) {
  return `${normalizeBaseUrl(baseUrl)}/mint/${checkedAddress(addr)}`;
}

/**
 * Fetches the RootSVM audit report for a program or token mint address from
 * `${baseUrl}/api/audit?address=<addr>` and returns the parsed JSON response.
 */
export async function auditAddress(addr, { baseUrl = DEFAULT_BASE_URL, fetchImpl = globalThis.fetch } = {}) {
  const address = checkedAddress(addr);
  const base = normalizeBaseUrl(baseUrl);
  if (typeof fetchImpl !== "function") {
    throw new TypeError("fetchImpl must be a function");
  }
  const response = await fetchImpl(`${base}/api/audit?address=${encodeURIComponent(address)}`, {
    headers: { accept: "application/json" },
  });
  if (!response.ok) {
    throw new Error(`RootSVM audit request failed with HTTP ${response.status}`);
  }
  return response.json();
}
