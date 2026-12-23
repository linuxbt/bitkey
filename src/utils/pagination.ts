import { LIMITS } from '../config/limits';

const MAX_PAGE_SIZE = LIMITS.pagination.maxPageSize;

export interface PaginationRequest {
  limit: number;
  offset: number;
}

export function parsePagination(url: URL): PaginationRequest | null {
  const pageSizeRaw = url.searchParams.get('pageSize');
  const continuationToken = url.searchParams.get('continuationToken');
  if (!pageSizeRaw && !continuationToken) return null;

  const parsedPageSize = pageSizeRaw ? Number(pageSizeRaw) : LIMITS.pagination.defaultPageSize;
  // deep840 M4: an invalid pageSize clamps to the default instead of
  // dropping pagination entirely (which returned the whole vault) or
  // 400ing clients that send a sloppy value.
  const pageSize = Number.isInteger(parsedPageSize) && parsedPageSize > 0
    ? parsedPageSize
    : LIMITS.pagination.defaultPageSize;

  const limit = Math.min(pageSize, MAX_PAGE_SIZE);
  const offset = decodeContinuationToken(continuationToken);

  return { limit, offset };
}

export function encodeContinuationToken(offset: number): string {
  return btoa(String(offset));
}

// deep1560: offsets are clamped, not trusted — a forged continuation
// token must not push an unbounded OFFSET into D1. Far above any real
// vault (per-user row caps are 20,000).
const MAX_PAGINATION_OFFSET = 1_000_000;

export function decodeContinuationToken(token: string | null): number {
  if (!token) return 0;
  try {
    const decoded = atob(token);
    const offset = Number(decoded);
    if (!Number.isInteger(offset) || offset < 0) return 0;
    return Math.min(offset, MAX_PAGINATION_OFFSET);
  } catch {
    return 0;
  }
}
