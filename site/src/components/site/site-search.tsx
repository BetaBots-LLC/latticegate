import { SearchIcon } from "lucide-react";
import { useCallback, useRef, useState } from "react";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "~/components/ui/command";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "~/components/ui/dialog";
import { cn } from "~/lib/utils";

type SearchDocument = { id: string; page: string; heading: string; url: string; text: string };
type Hit = SearchDocument & { score: number };
type Engine = { search: (query: string) => Hit[] };
type Status = "idle" | "loading" | "ready" | "failed";

/**
 * Loads the search engine and the index on first use only: neither is part
 * of the page until someone opens search. The index is a static file built
 * from the documentation (/search-index.json); nothing leaves the browser.
 */
const loadEngine = async (): Promise<Engine> => {
  const [{ default: MiniSearch }, response] = await Promise.all([import("minisearch"), fetch("/search-index.json")]);
  if (!response.ok) throw new Error(`search index: HTTP ${response.status}`);
  const documents = (await response.json()) as SearchDocument[];
  const index = new MiniSearch<SearchDocument>({
    fields: ["page", "heading", "text"],
    storeFields: ["page", "heading", "url", "text"],
    searchOptions: { boost: { heading: 3, page: 2 }, prefix: true, fuzzy: 0.15, combineWith: "AND" },
  });
  index.addAll(documents);
  return { search: (query) => index.search(query).slice(0, 14) as unknown as Hit[] };
};

const excerpt = (text: string) => (text.length > 140 ? `${text.slice(0, 140).replace(/\s+\S*$/, "")}…` : text);

export const SiteSearch = ({ className }: { className?: string }) => {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState<Status>("idle");
  const [selected, setSelected] = useState("");
  const engine = useRef<Engine | null>(null);

  const start = () => {
    setOpen(true);
    if (engine.current || status === "loading") return;
    setStatus("loading");
    loadEngine()
      .then((loaded) => {
        engine.current = loaded;
        setStatus("ready");
      })
      .catch(() => setStatus("failed"));
  };

  // "/" or Ctrl/⌘ K opens search. The listener lives as long as the button
  // (a ref callback with cleanup), and opens search by clicking it.
  const shortcut = useCallback((button: HTMLButtonElement | null) => {
    if (!button) return;
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      const typing = !!target && (target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName));
      const combo = event.key.toLowerCase() === "k" && (event.metaKey || event.ctrlKey);
      if (combo || (event.key === "/" && !typing)) {
        event.preventDefault();
        button.click();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  const hits =
    status === "ready" && engine.current && query.trim().length > 1 ? engine.current.search(query.trim()) : [];
  // The highlighted result: the one the reader moved to, else the first, so that Enter always opens something.
  const active = hits.some((hit) => hit.id === selected) ? selected : (hits[0]?.id ?? "");

  return (
    <>
      <button
        ref={shortcut}
        type="button"
        data-requires-js=""
        onClick={start}
        aria-keyshortcuts="/ Control+K Meta+K"
        className={cn(
          "inline-flex h-9 items-center gap-2 rounded-md border border-border bg-background px-2.5 text-sm text-muted-foreground transition-colors hover:border-input hover:text-foreground",
          className,
        )}
      >
        <SearchIcon aria-hidden="true" className="size-4" />
        <span className="hidden sm:inline">Search the docs</span>
        <span className="sr-only sm:hidden">Search the docs</span>
        <kbd className="hidden rounded border border-border px-1.5 font-mono text-[0.7rem] text-muted-foreground sm:inline">
          /
        </kbd>
      </button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent
          showCloseButton={false}
          className="top-[12vh] translate-y-0 gap-0 overflow-hidden p-0 sm:max-w-xl"
        >
          <DialogTitle className="sr-only">Search the documentation</DialogTitle>
          <DialogDescription className="sr-only">
            Type at least two characters. Results come from an index of this site, searched in your browser.
          </DialogDescription>
          <Command shouldFilter={false} value={active} onValueChange={setSelected} className="rounded-none">
            <CommandInput value={query} onValueChange={setQuery} placeholder="Search the documentation" />
            <CommandList className="max-h-[60vh]">
              {status === "loading" ? (
                <p className="px-4 py-6 text-sm text-muted-foreground">Loading the index…</p>
              ) : null}
              {status === "failed" ? (
                <p className="px-4 py-6 text-sm text-muted-foreground">
                  The search index could not be loaded. Browse the{" "}
                  <a className="link" href="/docs">
                    documentation
                  </a>{" "}
                  instead.
                </p>
              ) : null}
              {status === "ready" && query.trim().length > 1 ? (
                <CommandEmpty>No results for “{query.trim()}”.</CommandEmpty>
              ) : null}
              {hits.length > 0 ? (
                <CommandGroup heading="Documentation">
                  {hits.map((hit) => (
                    <CommandItem
                      key={hit.id}
                      value={hit.id}
                      onSelect={() => window.location.assign(hit.url)}
                      className="flex flex-col items-start gap-0.5 py-2"
                    >
                      <span className="text-sm text-foreground">
                        {hit.heading || hit.page}
                        {hit.heading ? <span className="text-muted-foreground"> · {hit.page}</span> : null}
                      </span>
                      {hit.text ? (
                        <span className="line-clamp-2 text-[0.8125rem] text-muted-foreground">{excerpt(hit.text)}</span>
                      ) : null}
                    </CommandItem>
                  ))}
                </CommandGroup>
              ) : null}
            </CommandList>
          </Command>
        </DialogContent>
      </Dialog>
    </>
  );
};
