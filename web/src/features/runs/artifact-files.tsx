import { useEffect, useMemo, useState } from "react";
import { get } from "@/api/browser";
import { faultOf, type Fault, type Loaded, UNREACHABLE } from "@/api/loaded";
import type { ArtifactDetail, ArtifactFile } from "@/api/types";
import { bytes, count } from "@/lib/format";
import { buttonLook } from "@/ui/button";
import { Field } from "@/ui/field";
import { Load, Problem, Skeleton } from "@/ui/load";
import { fileName, type Folder, folderTree, matching } from "./artifact-tree";

/** Rows beyond this would make the page slow to open; the search narrows the rest down. */
const SHOWN = 500;

export default function ArtifactFiles({ run, artifact, name }: { run: string; artifact: string; name: string }) {
  const [detail, setDetail] = useState<Loaded<ArtifactDetail> | null>(null);
  const [tries, setTries] = useState(0);
  const path = `/api/v1/runs/${run}/artifacts/${artifact}`;
  useEffect(() => {
    const stop = new AbortController();
    setDetail(null);
    get<ArtifactDetail>(path, stop.signal).then(setDetail, () => {});
    return () => stop.abort();
  }, [path, tries]);
  if (!detail) return <Skeleton className="mt-3 h-40" label="Reading the files" />;
  return (
    <div className="mt-3">
      <Load of={detail} what="the files" onRetry={() => setTries(tries + 1)}>
        {({ manifest, tenant }) =>
          manifest?.entries.length ? (
            <Files files={manifest.entries} tenant={tenant} path={path} name={name} />
          ) : (
            <p className="text-quiet">This artifact has no files.</p>
          )
        }
      </Load>
    </div>
  );
}

function Files({ files, tenant, path, name }: { files: ArtifactFile[]; tenant: string; path: string; name: string }) {
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState<ArtifactFile | null>(null);
  const found = useMemo(() => matching(files, search), [files, search]);
  const tree = useMemo(() => folderTree(found.slice(0, SHOWN)), [found]);
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Find a file" className="w-full max-w-xs">
          {(wiring) => (
            <input {...wiring} type="search" value={search} onChange={(event) => setSearch(event.target.value)} autoComplete="off" spellCheck={false} className="field" />
          )}
        </Field>
        <a className={buttonLook()} href={`${path}/archive?format=tar`} download={`${name}.tar`}>
          Download .tar
        </a>
        <a className={buttonLook()} href={`${path}/archive?format=zip`} download={`${name}.zip`}>
          Download .zip
        </a>
        <p role="status" className="text-small text-quiet">
          {found.length === files.length ? count(files.length, "file") : `${found.length} of ${count(files.length, "file")}`}
          {found.length > SHOWN ? `; the first ${SHOWN} are listed` : ""}
        </p>
      </div>
      {found.length ? (
        <div className="max-h-96 overflow-auto rounded-panel border border-line p-3" role="region" aria-label="Files" tabIndex={0}>
          <Level folder={tree} tenant={tenant} open={open} onOpen={setOpen} />
        </div>
      ) : (
        <p className="text-quiet">No file's path contains that.</p>
      )}
      {open ? <Preview key={open.path} file={open} url={`${path}/preview?path=${encodeURIComponent(open.path)}`} /> : null}
    </div>
  );
}

function Level({
  folder,
  tenant,
  open,
  onOpen,
}: {
  folder: Folder;
  tenant: string;
  open: ArtifactFile | null;
  onOpen: (file: ArtifactFile | null) => void;
}) {
  return (
    <ul className="space-y-1">
      {folder.folders.map((child) => (
        <li key={child.path}>
          <span className="font-semibold break-all">{child.name}/</span>
          <div className="ml-1.5 border-l border-line pl-3">
            <Level folder={child} tenant={tenant} open={open} onOpen={onOpen} />
          </div>
        </li>
      ))}
      {folder.files.map((file) => {
        const shown = open?.path === file.path;
        return (
          <li key={file.path} className="flex flex-wrap items-center gap-x-4">
            <span className="min-w-0 break-all">{fileName(file.path)}</span>
            <span className="text-small whitespace-nowrap text-quiet">{bytes(file.len)}</span>
            {file.preview ? (
              <button type="button" className="min-h-6 underline" aria-expanded={shown} onClick={() => onOpen(shown ? null : file)}>
                {shown ? "Close" : "View"}
                <span className="sr-only"> {file.path}</span>
              </button>
            ) : null}
            <a className="inline-flex min-h-6 items-center underline" href={`/api/v1/tenants/${encodeURIComponent(tenant)}/objects/${file.digest}`} download={fileName(file.path)}>
              Download<span className="sr-only"> {file.path}</span>
            </a>
          </li>
        );
      })}
    </ul>
  );
}

type Shown = { text: string; cut: boolean } | Fault;

/** The controller sends previews as downloads, so nothing a job wrote is ever a document of this origin. */
function Preview({ file, url }: { file: ArtifactFile; url: string }) {
  const [shown, setShown] = useState<Shown | null>(null);
  const image = file.preview === "image";
  useEffect(() => {
    if (image) return;
    const stop = new AbortController();
    fetch(url, { signal: stop.signal, credentials: "same-origin" })
      .then(async (response): Promise<Shown> =>
        response.ok ? { text: await response.text(), cut: response.headers.get("x-sentinel-truncated") === "true" } : faultOf(response),
      )
      .catch(() => UNREACHABLE)
      .then((result) => {
        if (!stop.signal.aborted) setShown(result);
      });
    return () => stop.abort();
  }, [url, image]);
  return (
    <section aria-labelledby="preview" className="space-y-2">
      <h4 id="preview" className="font-semibold break-all">
        {file.path}
      </h4>
      <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 text-small">
        <dt className="text-quiet">Digest</dt>
        <dd className="font-mono break-all">{file.digest}</dd>
      </dl>
      {image ? (
        // Its size is not known before it loads, and the optimizer would need the reader's session.
        <img src={url} alt={`Contents of ${file.path}`} className="max-h-96 max-w-full rounded-panel border border-line" />
      ) : !shown ? (
        <Skeleton className="h-40" label="Reading the file" />
      ) : "code" in shown ? (
        <Problem fault={shown} what="this file" />
      ) : (
        <>
          <pre tabIndex={0} role="region" aria-label={`Contents of ${file.path}`} className="max-h-96 overflow-auto rounded-panel bg-surface p-3 font-mono text-[0.75rem] leading-[1.125rem]">
            {shown.text}
          </pre>
          {shown.cut ? <p className="text-small text-quiet">This is the first part of the file. Download it to see all of it.</p> : null}
        </>
      )}
    </section>
  );
}
