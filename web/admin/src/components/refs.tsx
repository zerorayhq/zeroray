// Display names for resource references: lists the referenced collection
// once (cached) and falls back to the ID when it cannot be read.
import { useQuery } from "@tanstack/react-query";
import { api, type Page } from "@zeroray/ui-kit";
import type { RefSource } from "../resources/types.ts";
import { useSession } from "../session.tsx";

export function useRefItems(ref: RefSource | undefined) {
  const { can } = useSession();
  const allowed = ref ? can(ref.op) : false;
  return useQuery({
    queryKey: ["ref", ref?.collection, ref?.query ?? {}],
    enabled: !!ref && allowed,
    staleTime: 30_000,
    queryFn: async () => {
      const r = await api.get<Page<Record<string, unknown>>>(ref?.collection ?? "", { limit: 200, ...(ref?.query ?? {}) });
      return r.data.items;
    },
  });
}

export function RefLabel({ source, id }: { source: RefSource; id: string | null | undefined }) {
  const { data } = useRefItems(source);
  if (!id) return null;
  const item = data?.find((i) => i.id === id);
  return <span title={id}>{item ? source.label(item) : id}</span>;
}
