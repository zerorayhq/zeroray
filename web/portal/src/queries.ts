import { useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { ApiError, getMe, listAccessRequests, listApplications, listRequestableApplications, type Me } from "./api.ts";

export const meKey = ["me"] as const;
export const applicationsKey = ["applications"] as const;
export const requestableKey = ["requestable-applications"] as const;
export const accessRequestsKey = ["access-requests"] as const;

export function useMe() {
  return useQuery({ queryKey: meKey, queryFn: getMe, staleTime: 60_000 });
}

export function useApplications() {
  return useQuery({ queryKey: applicationsKey, queryFn: listApplications, staleTime: 30_000 });
}

/** Applications the user may request access to; always fresh, since eligibility changes with every request. */
export function useRequestableApplications() {
  return useQuery({ queryKey: requestableKey, queryFn: listRequestableApplications, staleTime: 0 });
}

/**
 * The user's own access requests. While the page is open they are reloaded
 * every 30 seconds, so a decision shows without a reload (ADR-0069 decision 8).
 */
export function useAccessRequests() {
  return useQuery({ queryKey: accessRequestsKey, queryFn: listAccessRequests, staleTime: 0, refetchInterval: 30_000 });
}

/** The CSRF token of the current session (GET /me). */
export function csrfToken(client: QueryClient): string | undefined {
  return client.getQueryData<Me | null>(meKey)?.csrf_token;
}

/** A 401 anywhere means the session ended: drop it so the login page shows. */
export function handleUnauthenticated(client: QueryClient, err: unknown): boolean {
  if (err instanceof ApiError && err.status === 401) {
    client.setQueryData(meKey, null);
    client.removeQueries({ queryKey: applicationsKey });
    client.removeQueries({ queryKey: requestableKey });
    client.removeQueries({ queryKey: accessRequestsKey });
    return true;
  }
  return false;
}

export { useQueryClient };
