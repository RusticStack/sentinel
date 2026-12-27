"use client";
import { useEffect, useMemo, useState } from "react";
import { get } from "@/api/browser";
import { type Fault, faultOf, type Loaded, UNREACHABLE } from "@/api/loaded";
import type { Artifact, ArtifactDetail, ArtifactFile } from "@/api/types";
import { Button, buttonVariants } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { ChevronLeftIcon, DownloadIcon, FileIcon, FolderIcon, SearchIcon } from "@/components/ui/icons";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { Skeleton } from "@/components/ui/skeleton";
import { fileName, type Folder, folderTree, matching } from "@/features/runs/artifact-tree";
import { bytes, count, shortSha } from "@/lib/format";

/** Rows beyond this would make the list slow to open; the search narrows the rest down. */
const SHOWN = 500;

/** The files of an artifact at the left, the one that is looked at beside them. */
export default function ArtifactDialog({ run, artifact, onClose }: { run: string; artifact: Artifact; onClose: () => void }) {
  const [detail, setDetail] = useState<Loaded<ArtifactDetail> | null>(null);
  const [tries, setTries] = useState(0);
  const path = `/api/v1/runs/${run}/artifacts/${artifact.id}`;
  useEffect(() => {
    const stop = new AbortController();
    setDetail(null);
    get<ArtifactDetail>(path, stop.signal).then(setDetail, () => {});
    return () => stop.abort();
  }, [path, tries]);
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent className="h-[min(44rem,calc(100dvh-2rem))]! max-w-5xl! gap-0! overflow-hidden! p-0!">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b py-3 pr-14 pl-4">
          <div className="min-w-0 flex-1 max-sm:basis-full">
            <DialogTitle className="truncate font-mono text-sm! font-medium!">{artifact.name}</DialogTitle>
            <DialogDescription className="text-xs">
              {count(artifact.entries, "file")}, {bytes(artifact.bytes)}
              {artifact.job_name ? `, from ${artifact.job_name}` : ""}
            </DialogDescription>
          </div>
          {["zip", "tar"].map((format) => (
            <a key={format} className={buttonVariants({ size: "sm" })} href={`${path}/archive?format=${format}`} download={`${artifact.name}.${format}`}>
              <DownloadIcon className="size-3.5" />
              <span className="max-sm:sr-only">Download</span> .{format}
            </a>
          ))}
        </div>
        {!detail ? (
          <Reading label="Reading the files" />
        ) : !detail.ok ? (
          <Failed what="the files" fault={detail.error} onRetry={() => setTries(tries + 1)} />
        ) : detail.value.manifest?.entries.length ? (
          <Files files={detail.value.manifest.entries} tenant={detail.value.tenant} path={path} />
        ) : (
          <p className="p-4 text-muted-foreground">This artifact has no files.</p>
        )}
      </DialogContent>
    </Dialog>
  );
}

const Reading = ({ label }: { label: string }) => (
  <div role="status" className="flex flex-col gap-3 p-4">
    <span className="sr-only">{label}</span>
    {[40, 55, 35, 48].map((width) => (
      <span key={width} style={{ width: `${width}%` }}>
        <Skeleton className="h-3" />
      </span>
    ))}
  </div>
);

function Failed({ what, fault, onRetry }: { what: string; fault: Fault; onRetry?: () => void }) {
  return (
    <div className="p-4">
      <p className="font-medium">Could not read {what}.</p>
      <p className="text-muted-foreground">{fault.message}</p>
      {onRetry && fault.status !== 403 ? (
        <Button size="sm" className="mt-3" onClick={onRetry}>
          Try again
        </Button>
      ) : null}
    </div>
  );
}

function Files({ files, tenant, path }: { files: ArtifactFile[]; tenant: string; path: string }) {
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState<ArtifactFile | null>(() => (matchMedia("(width >= 48rem)").matches ? (files.find(({ preview }) => preview) ?? null) : null));
  const found = useMemo(() => matching(files, search), [files, search]);
  const tree = useMemo(() => folderTree(found.slice(0, SHOWN)), [found]);
  return (
    <div className="grid min-h-0 flex-1 md:grid-cols-[19rem_minmax(0,1fr)]">
      <div className={`flex min-h-0 min-w-0 flex-col md:border-r ${open ? "max-md:hidden" : ""}`}>
        <div className="border-b p-2">
          <InputGroup>
            <SearchIcon />
            <InputGroupInput type="search" aria-label="Find a file" placeholder="Find a file" value={search} onChange={(event) => setSearch(event.target.value)} autoComplete="off" spellCheck={false} />
          </InputGroup>
        </div>
        <p role="status" className="px-4 pt-2 text-xs text-faint">
          {found.length === files.length ? count(files.length, "file") : `${found.length} of ${count(files.length, "file")}`}
          {found.length > SHOWN ? `; the first ${SHOWN} are listed` : ""}
        </p>
        <div role="region" aria-label="Files" tabIndex={0} className="min-h-0 flex-1 overflow-auto p-2 -outline-offset-2!">
          <Level folder={tree} tenant={tenant} depth={0} open={open} onOpen={setOpen} />
        </div>
      </div>
      <div className={`min-h-0 min-w-0 flex-col bg-well ${open ? "flex" : "hidden md:flex"}`}>
        {open ? <Preview key={open.path} file={open} url={`${path}/preview?path=${encodeURIComponent(open.path)}`} onBack={() => setOpen(null)} /> : <p className="p-4 text-muted-foreground">Text files and pictures can be seen here.</p>}
      </div>
    </div>
  );
}

const inset = (depth: number) => ({ paddingLeft: `${0.5 + depth}rem` });

function Level({ folder, tenant, depth, open, onOpen }: { folder: Folder; tenant: string; depth: number; open: ArtifactFile | null; onOpen: (file: ArtifactFile) => void }) {
  return (
    <ul>
      {folder.folders.map((child) => (
        <li key={child.path}>
          <span className="flex h-7 items-center gap-2 text-xs text-muted-foreground" style={inset(depth)}>
            <FolderIcon className="size-3.5 text-faint" />
            <span className="truncate" title={child.path}>
              {child.name}
            </span>
          </span>
          <Level folder={child} tenant={tenant} depth={depth + 1} open={open} onOpen={onOpen} />
        </li>
      ))}
      {folder.files.map((file) => {
        const name = fileName(file.path);
        const label = (
          <>
            <FileIcon className="size-3.5 text-faint" />
            <span className="min-w-0 flex-1 truncate" title={file.path}>
              {name}
            </span>
            <span className="shrink-0 text-faint">{bytes(file.len)}</span>
          </>
        );
        return (
          <li key={file.path} className="flex items-center">
            {file.preview ? (
              <button type="button" aria-label={`${name}, view ${file.path}`} aria-current={open?.path === file.path ? "true" : undefined} onClick={() => onOpen(file)} className="flex h-7 min-w-0 flex-1 items-center gap-2 rounded-md pr-2 text-left text-xs transition-colors hover:bg-secondary aria-[current]:bg-secondary pointer-coarse:h-10" style={inset(depth)}>
                {label}
              </button>
            ) : (
              <span className="flex h-7 min-w-0 flex-1 items-center gap-2 pr-2 text-xs" style={inset(depth)}>
                {label}
              </span>
            )}
            <a className={buttonVariants({ variant: "ghost", size: "icon-sm" })} aria-label={`Download ${file.path}`} href={`/api/v1/tenants/${encodeURIComponent(tenant)}/objects/${file.digest}`} download={name}>
              <DownloadIcon className="size-3.5" />
            </a>
          </li>
        );
      })}
    </ul>
  );
}

type Shown = { text: string; cut: boolean } | Fault;

/** The controller sends previews as downloads, so nothing a job wrote is ever a document of this origin. */
function Preview({ file, url, onBack }: { file: ArtifactFile; url: string; onBack: () => void }) {
  const [shown, setShown] = useState<Shown | null>(null);
  const image = file.preview === "image";
  useEffect(() => {
    if (image) return;
    const stop = new AbortController();
    fetch(url, { signal: stop.signal, credentials: "same-origin" })
      .then(async (response): Promise<Shown> => (response.ok ? { text: await response.text(), cut: response.headers.get("x-sentinel-truncated") === "true" } : faultOf(response)))
      .catch(() => UNREACHABLE)
      .then((result) => {
        if (!stop.signal.aborted) setShown(result);
      });
    return () => stop.abort();
  }, [url, image]);
  return (
    <>
      <div className="flex min-h-9 items-center gap-2 border-b px-4 text-xs">
        <Button variant="ghost" size="icon-sm" className="-ml-2 md:hidden" aria-label="All files" onClick={onBack}>
          <ChevronLeftIcon />
        </Button>
        <h3 className="min-w-0 flex-1 truncate font-mono" title={file.path}>
          {file.path}
        </h3>
        <span className="shrink-0 font-mono text-faint" title={file.digest}>
          sha256 {shortSha(file.digest)}
        </span>
      </div>
      {image ? (
        // Its size is not known before it loads, and the optimizer would need the reader's session.
        <div className="min-h-0 flex-1 overflow-auto p-4">
          <img src={url} alt={`Contents of ${file.path}`} className="max-w-full" />
        </div>
      ) : !shown ? (
        <Reading label="Reading the file" />
      ) : "code" in shown ? (
        <Failed what="this file" fault={shown} />
      ) : (
        <>
          <pre tabIndex={0} role="region" aria-label={`Contents of ${file.path}`} className="min-h-0 flex-1 overflow-auto p-4 font-mono text-xs leading-5 -outline-offset-2!">
            {shown.text}
          </pre>
          {shown.cut ? <p className="border-t px-4 py-2 text-xs text-muted-foreground">This is the first part of the file. Download it to see all of it.</p> : null}
        </>
      )}
    </>
  );
}
