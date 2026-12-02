// Renders the Markdown subset of markdownParse.ts as React elements.
import type { ReactNode } from "react";
import { parseMarkdown, type Block, type Inline } from "./markdownParse.ts";

function inline(nodes: Inline[], onLink?: (href: string) => boolean): ReactNode[] {
  return nodes.map((n, i) => {
    switch (n.type) {
      case "text":
        return n.text;
      case "code":
        return <code key={i}>{n.text}</code>;
      case "strong":
        return <strong key={i}>{inline(n.children, onLink)}</strong>;
      case "em":
        return <em key={i}>{inline(n.children, onLink)}</em>;
      case "link": {
        const external = n.href.startsWith("https:");
        return (
          <a
            key={i}
            href={n.href}
            {...(external ? { target: "_blank", rel: "noopener noreferrer" } : {})}
            onClick={(e) => {
              if (!external && onLink && onLink(n.href)) e.preventDefault();
            }}
          >
            {inline(n.children, onLink)}
          </a>
        );
      }
    }
  });
}

function block(b: Block, i: number, headingOffset: number, onLink?: (href: string) => boolean): ReactNode {
  switch (b.type) {
    case "heading": {
      const level = Math.min(6, b.level + headingOffset);
      const Tag = `h${level}` as "h2";
      return <Tag key={i}>{inline(b.children, onLink)}</Tag>;
    }
    case "paragraph":
      return <p key={i}>{inline(b.children, onLink)}</p>;
    case "code":
      return (
        <pre key={i} tabIndex={0}>
          <code>{b.text}</code>
        </pre>
      );
    case "list": {
      const items = b.items.map((it, j) => <li key={j}>{inline(it, onLink)}</li>);
      return b.ordered ? <ol key={i}>{items}</ol> : <ul key={i}>{items}</ul>;
    }
  }
}

export interface MarkdownProps {
  source: string;
  /** Added to heading levels, so "#" in a help page renders below the page's own heading. */
  headingOffset?: number;
  /** Called for local links; return true when the link was handled (client-side navigation). */
  onLocalLink?: (href: string) => boolean;
}

export function Markdown({ source, headingOffset = 1, onLocalLink }: MarkdownProps) {
  return <div className="ok-markdown">{parseMarkdown(source).map((b, i) => block(b, i, headingOffset, onLocalLink))}</div>;
}
