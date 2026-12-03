import { lazy, Suspense, useEffect } from "react";
import { ApiError } from "./api.ts";
import { resetAutoLogin } from "./autoLogin.ts";
import { Card, Layout } from "./components/Layout.tsx";
import { Spinner } from "./components/Spinner.tsx";
import { AppHostPage } from "./pages/AppHostPage.tsx";
import { Denied } from "./pages/Denied.tsx";
import { ErrorCard, ErrorPage } from "./pages/ErrorPage.tsx";
import { Launch } from "./pages/Launch.tsx";
import { Launcher } from "./pages/Launcher.tsx";
import { LoggedOut } from "./pages/LoggedOut.tsx";
import { Login } from "./pages/Login.tsx";
import { MyRequests } from "./pages/MyRequests.tsx";
import { RequestAccess } from "./pages/RequestAccess.tsx";
import { NotFound } from "./pages/NotFound.tsx";
import { useMe } from "./queries.ts";
import { match, useLocation } from "./router.ts";

// The remote session shell carries the remote client and its Guacamole
// runtime; it loads only when a remote session opens.
const RemoteSession = lazy(() => import("./pages/RemoteSession.tsx").then((m) => ({ default: m.RemoteSession })));

export function App() {
  const location = useLocation();
  const { path } = location;

  // Pages that need no session and make no Portal API call.
  if (path === "/.zeroray/denied") return <AppHostPage location={location} kind="denied" />;
  if (path === "/.zeroray/error") return <AppHostPage location={location} kind="error" />;
  if (path === "/error") return <ErrorPage location={location} />;
  if (path === "/logged-out") return <LoggedOut />;

  return <SessionRoutes location={location} />;
}

function SessionRoutes({ location }: { location: ReturnType<typeof useLocation> }) {
  const me = useMe();
  const { path } = location;
  const signedIn = Boolean(me.data);
  useEffect(() => {
    // A session exists: the next visit without one may sign in automatically again.
    if (signedIn) resetAutoLogin();
  }, [signedIn]);

  if (me.isPending) {
    return (
      <Layout narrow>
        <Card>
          <Spinner />
        </Card>
      </Layout>
    );
  }
  if (me.isError) {
    const code = me.error instanceof ApiError ? me.error.code : undefined;
    const requestId = me.error instanceof ApiError ? me.error.requestId : undefined;
    return (
      <Layout narrow>
        <ErrorCard code={code} requestId={requestId} />
      </Layout>
    );
  }
  // prompt=login (FR-IDN-04): /auth/start sends the browser here to choose
  // a provider for a new login even while a session exists.
  if (me.data === null || (path === "/" && location.query.get("prompt") === "login")) return <Login />;

  if (path === "/") return <Launcher me={me.data} />;
  if (path === "/denied") return <Denied me={me.data} location={location} />;
  // Time-limited access requests (FR-POL-09, ADR-0069).
  if (path === "/requests/new") return <RequestAccess me={me.data} location={location} />;
  if (path === "/requests") return <MyRequests me={me.data} location={location} />;
  const launch = match("/launch/:id", path);
  if (launch?.id) return <Launch key={launch.id} me={me.data} id={launch.id} />;
  const session = match("/session/:id", path);
  if (session?.id) {
    return (
      <Suspense
        fallback={
          <Layout me={me.data} narrow>
            <Card>
              <Spinner />
            </Card>
          </Layout>
        }
      >
        <RemoteSession key={session.id} me={me.data} id={session.id} />
      </Suspense>
    );
  }
  return <NotFound me={me.data} />;
}
