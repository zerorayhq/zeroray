// The current principal (GET /me) and its CSRF token.
import { createContext, useContext, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, isApiError, setCsrfToken } from "@zeroray/ui-kit";
import type { admin } from "@zeroray/api";
import { can as canRole, homePath } from "./auth.ts";
import type { OperationId } from "./generated/operations.ts";

export type Principal = admin.components["schemas"]["Principal"];

interface Session {
  principal: Principal;
  can: (op: OperationId) => boolean;
  /** The principal's landing page. */
  home: string;
  logout: () => Promise<void>;
}

const SessionContext = createContext<Session | null>(null);

export function useMeQuery() {
  return useQuery({
    queryKey: ["me"],
    queryFn: async () => {
      try {
        const r = await api.get<Principal>("/me");
        setCsrfToken(r.data.csrf_token);
        return r.data;
      } catch (e) {
        if (isApiError(e, 401)) {
          setCsrfToken(null);
          return null;
        }
        throw e;
      }
    },
    staleTime: 60_000,
  });
}

export function SessionProvider({ principal, children }: { principal: Principal; children: ReactNode }) {
  const qc = useQueryClient();
  const value: Session = {
    principal,
    can: (op) => canRole(principal.roles, op),
    home: homePath(principal.roles),
    logout: async () => {
      try {
        await api.post("/auth/logout");
      } finally {
        setCsrfToken(null);
        // Keep the "me" query (its observer shows the login page); drop the rest.
        qc.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" });
        qc.setQueryData(["me"], null);
      }
    },
  };
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): Session {
  const s = useContext(SessionContext);
  if (!s) throw new Error("useSession outside SessionProvider");
  return s;
}
