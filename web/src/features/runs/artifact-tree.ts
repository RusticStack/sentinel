import type { ArtifactFile } from "@/api/types.ts";

export interface Folder {
  name: string;
  path: string;
  folders: Folder[];
  files: ArtifactFile[];
}

export const fileName = (path: string) => path.slice(path.lastIndexOf("/") + 1);

/** The manifest's flat list as folders, in one pass; names sort by code unit so every reader sees the same order. */
export function folderTree(files: ArtifactFile[]): Folder {
  const root: Folder = { name: "", path: "", folders: [], files: [] };
  const known = new Map([["", root]]);
  const folder = (path: string): Folder => {
    const found = known.get(path);
    if (found) return found;
    const made: Folder = { name: fileName(path), path, folders: [], files: [] };
    known.set(path, made);
    folder(path.slice(0, Math.max(0, path.lastIndexOf("/")))).folders.push(made);
    return made;
  };
  for (const file of files) folder(file.path.slice(0, Math.max(0, file.path.lastIndexOf("/")))).files.push(file);
  for (const { folders, files } of known.values()) {
    folders.sort((a, b) => (a.name < b.name ? -1 : 1));
    files.sort((a, b) => (a.path < b.path ? -1 : 1));
  }
  return root;
}

export function matching(files: ArtifactFile[], search: string): ArtifactFile[] {
  const needle = search.trim().toLowerCase();
  return needle ? files.filter(({ path }) => path.toLowerCase().includes(needle)) : files;
}
