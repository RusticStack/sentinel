"use client";
import { useState } from "react";
import type { BoundSource } from "@/api/sources";
import { useChange } from "@/components/form/use-change";
import { Button } from "@/components/ui/button";
import { later } from "@/lib/later";
import type { Asked } from "./source-dialogs";

const load = () => import("./source-dialogs");
const SourceDialogs = later(load);
const Final = later(() => import("@/components/form/final"));

/** What an administrator can change about where a repository comes from. */
export function SourceActions({ slug, name, source }: { slug: string; name: string; source: BoundSource }) {
  const { send } = useChange();
  const [asked, setAsked] = useState<Asked | "remove" | null>(null);
  const opener = { size: "sm", "aria-haspopup": "dialog", onPointerEnter: load, onFocus: load } as const;
  const path = `/api/v1/tenants/${encodeURIComponent(slug)}/repos/${encodeURIComponent(name)}/source`;
  return (
    <div className="flex flex-wrap gap-2 px-(--gutter) pb-4">
      <Button {...opener} onClick={() => setAsked("change")}>
        {source.revoked ? "Connect again" : "Change"}
      </Button>
      {source.kind === "git" && !source.revoked ? (
        <Button {...opener} onClick={() => setAsked("token")}>
          {source.hook_token_ms ? "New hook token" : "Set up a hook"}
        </Button>
      ) : null}
      {source.revoked ? null : (
        <Button size="sm" variant="ghost" aria-haspopup="dialog" onClick={() => setAsked("remove")}>
          Remove
        </Button>
      )}
      {asked === "remove" ? (
        <Final
          title={`Remove ${name}?`}
          action="Remove"
          name={name}
          last={`Pushes start no more runs at once.${source.kind === "git" ? " The stored key or token is destroyed for good." : ""} Its runs stay.`}
          keep="Cancel"
          leaves
          onClose={() => setAsked(null)}
          onConfirm={async (proof) => {
            const result = await send("remove", path, { method: "DELETE", body: { proof } }, `${name} is removed. Its runs stay.`);
            return result.ok ? null : result.error;
          }}
        >
          <p>Pushes start no more runs here at once.{source.kind === "git" ? " The stored key or token and the hook's token are destroyed." : ""}</p>
          <p>Its runs, secrets and settings stay. {source.kind === "github" ? "Adding it again brings them back." : "You can connect it again on this page."}</p>
        </Final>
      ) : asked ? (
        <SourceDialogs asked={asked} path={path} name={name} source={source} onClose={() => setAsked(null)} />
      ) : null}
    </div>
  );
}
