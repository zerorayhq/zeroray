import { useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { ApiError, getMe, listApplications, type Me } from "./api.ts";

export const meKey = ["me"] as const;
export const applicationsKey = ["applications"] as const;

export function useMe() {
  return useQuery({ queryKey: meKey, queryFn: getMe, staleTime: 60_000 });
}

export function useApplications() {
  return useQuery({ queryKey: applicationsKey, queryFn: listApplications, staleTime: 30_000 });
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
    return true;
  }
  return false;
}

export { useQueryClient };
