// A minimal history router: the applications have a fixed set of routes and
// need no routing dependency.
import { useEffect, useState } from "react";

export interface Location {
  path: string;
  query: URLSearchParams;
}

const changeEvent = "zeroray:navigate";

function current(): Location {
  return { path: window.location.pathname, query: new URLSearchParams(window.location.search) };
}

export function useLocation(): Location {
  const [location, setLocation] = useState(current);
  useEffect(() => {
    const update = () =>
      setLocation((prev) => {
        const next = current();
        return next.path === prev.path && next.query.toString() === prev.query.toString() ? prev : next;
      });
    window.addEventListener("popstate", update);
    window.addEventListener(changeEvent, update);
    // A navigation between this render and the subscription (for example a
    // child's redirect effect, which runs before this one) is caught up.
    update();
    return () => {
      window.removeEventListener("popstate", update);
      window.removeEventListener(changeEvent, update);
    };
  }, []);
  return location;
}

/** True for a same-origin absolute path ("/x"), false for "//host" and URLs. */
export function isLocalPath(path: string): boolean {
  return path.startsWith("/") && !path.startsWith("//") && !path.startsWith("/\\");
}

/** Navigates inside the application. Only same-origin paths are accepted. */
export function navigate(path: string, options: { replace?: boolean } = {}): void {
  if (!isLocalPath(path)) {
    throw new Error(`navigate: not a local path: ${path}`);
  }
  if (options.replace) {
    window.history.replaceState(null, "", path);
  } else {
    window.history.pushState(null, "", path);
  }
  window.dispatchEvent(new Event(changeEvent));
}

/** Matches "/things/:id" style patterns; returns the parameters or null. */
export function match(pattern: string, path: string): Record<string, string> | null {
  const p = pattern.split("/");
  const s = path.replace(/\/+$/, "").split("/");
  if (path === "/") s.splice(0, s.length, "", "");
  if (p.length !== s.length) {
    return null;
  }
  const params: Record<string, string> = {};
  for (let i = 0; i < p.length; i++) {
    const part = p[i] ?? "";
    const value = s[i] ?? "";
    if (part.startsWith(":")) {
      if (value === "") {
        return null;
      }
      try {
        params[part.slice(1)] = decodeURIComponent(value);
      } catch {
        return null;
      }
    } else if (part !== value) {
      return null;
    }
  }
  return params;
}
