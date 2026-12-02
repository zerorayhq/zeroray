import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { isApiError } from "@zeroray/ui-kit";
import { App } from "./App.tsx";
import { I18nProvider } from "./i18n/I18nProvider.tsx";
import "@zeroray/ui-kit/styles.css";
import "./styles.css";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // A 4xx answer is final; retry only transport failures and 5xx.
      retry: (count, error) => {
        const status = isApiError(error) ? error.status : 0;
        return count < 2 && (status === 0 || status >= 500);
      },
      refetchOnWindowFocus: false,
    },
  },
});

// An expired admin session turns any call into 401: show the login again.
queryClient.getQueryCache().subscribe((event) => {
  if (event.type === "updated" && isApiError(event.query.state.error, 401) && event.query.queryKey[0] !== "me") {
    queryClient.setQueryData(["me"], null);
  }
});

const root = document.getElementById("root");
if (root) {
  createRoot(root).render(
    <StrictMode>
      <QueryClientProvider client={queryClient}>
        <I18nProvider>
          <App />
        </I18nProvider>
      </QueryClientProvider>
    </StrictMode>,
  );
}
