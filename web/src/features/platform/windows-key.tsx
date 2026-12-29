"use client";
import { useState } from "react";
import type { Windows } from "@/api/administration";
import { useChange, why } from "@/components/form/use-change";
import { Ago } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { later } from "@/lib/later";
import { editionName, KEY_PATH } from "./windows-editions";

const Confirm = later(() => import("@/components/form/confirm"));
const WindowsKeyDialog = later(() => import("./windows-key-dialog"));

export function WindowsKey({ editions, held }: { editions: string[]; held: Windows["key"] }) {
  const [asking, setAsking] = useState(false);
  const [removing, setRemoving] = useState(false);
  const { send } = useChange();
  return (
    <div className="flex flex-wrap items-center gap-x-6 gap-y-2.5 border-t px-(--gutter) py-3">
      {held ? (
        <div className="min-w-0 flex-1 basis-72">
          <p>
            {editionName(held.edition)}, key ends in <span className="font-mono">{held.ends_in}</span>
          </p>
          <p className="text-xs break-words text-muted-foreground">
            Set by {held.by ?? "the command line of the controller"}, <Ago ms={held.set_ms} />
          </p>
        </div>
      ) : (
        <p className="min-w-0 flex-1 basis-72 text-muted-foreground">There is no key.</p>
      )}
      <div className="flex gap-2">
        <Button size="sm" aria-haspopup="dialog" onClick={() => setAsking(true)}>
          {held ? "Replace key" : "Enter key"}
        </Button>
        {held ? (
          <Button size="sm" aria-haspopup="dialog" onClick={() => setRemoving(true)}>
            Remove key
          </Button>
        ) : null}
      </div>
      {asking ? <WindowsKeyDialog editions={editions} onClose={() => setAsking(false)} /> : null}
      {removing ? (
        <Confirm
          title="Remove the product key?"
          action="Remove key"
          leaves
          onConfirm={async () => {
            const result = await send("remove", KEY_PATH, { method: "DELETE" }, "The key is removed.");
            return result.ok ? null : why(result.error);
          }}
          onClose={() => setRemoving(false)}
        >
          Nothing here can show it again: to store it once more, you need it from where you got it.
        </Confirm>
      ) : null}
    </div>
  );
}
