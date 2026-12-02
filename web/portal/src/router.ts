// A minimal history router: the portal has a handful of routes and needs no
// routing dependency.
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
    const update = () => setLocation(current());
    window.addEventListener("popstate", update);
    window.addEventListener(changeEvent, update);
    return () => {
      window.removeEventListener("popstate", update);
      window.removeEventListener(changeEvent, update);
    };
  }, []);
  return location;
}

/** Navigates inside the portal. Only same-origin paths are accepted. */
export function navigate(path: string, options: { replace?: boolean } = {}): void {
  if (!path.startsWith("/") || path.startsWith("//")) {
    throw new Error(`navigate: not a portal path: ${path}`);
  }
  if (options.replace) {
    window.history.replaceState(null, "", path);
  } else {
    window.history.pushState(null, "", path);
  }
  window.dispatchEvent(new Event(changeEvent));
  window.scrollTo(0, 0);
}

/** Matches "/launch/:id" style patterns; returns the parameters or null. */
export function match(pattern: string, path: string): Record<string, string> | null {
  const p = pattern.split("/");
  const s = path.split("/");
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
