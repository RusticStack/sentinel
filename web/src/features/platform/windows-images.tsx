"use client";
import { useState } from "react";
import type { Windows, WindowsImage, WindowsLicence } from "@/api/administration";
import { useChange } from "@/components/form/use-change";
import { Ago } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { later } from "@/lib/later";
import { daysLeft, editionName, KEY_NAME } from "./windows-editions";

const Final = later(() => import("@/components/form/final"));

export function WindowsImages({ images, held, now }: { images: WindowsImage[]; held: Windows["key"]; now: number }) {
  if (images.length === 0) return <p className="border-t px-(--gutter) py-3 text-muted-foreground">No worker has an image. An image is built on the worker&apos;s own machine.</p>;
  return (
    <ul>
      {images.map((image) => (
        <Image key={image.worker} image={image} held={held} now={now} />
      ))}
    </ul>
  );
}

function licenceWords(licence: WindowsLicence, now: number): string {
  switch (licence.state) {
    case "trial":
      return daysLeft(licence.ends_ms, now);
    case "activated":
      return `${editionName(licence.edition)}, activated with a key of the kind ${licence.channel}`;
    case "refused":
      return "Not activated";
  }
}

function Image({ image, held, now }: { image: WindowsImage; held: Windows["key"]; now: number }) {
  const [asking, setAsking] = useState(false);
  const { send } = useChange();
  const { activation, licence } = image;
  const kept = licence.state === "refused" && licence.kept;
  // Microsoft was asked for it before.
  const another = licence.state === "refused" && !licence.kept;
  // And had an error itself: nobody was granted anything.
  const service = another && licence.service_error;
  const verb = kept ? "Go on" : service ? "Ask Microsoft again" : another ? "Use another activation" : "Activate";
  return (
    <li className="flex flex-wrap items-center gap-x-6 gap-y-2.5 border-t px-(--gutter) py-3">
      <div className="min-w-0 flex-1 basis-72">
        <p className="break-words">
          {image.name} on {image.worker_name}: {licenceWords(licence, now)}
        </p>
        <p className="text-xs break-words text-muted-foreground">{image.refusal ? `Takes no jobs: ${image.refusal}` : "Takes jobs."}</p>
        {image.failed ? <p className="text-xs break-words text-muted-foreground">The last activation left the image as it was: {image.failed}</p> : null}
        {activation ? (
          <p className="text-xs text-muted-foreground">
            {activation.given ? "Being activated" : "Waits for the worker to be activated"}, asked for <Ago ms={activation.asked_ms} />
          </p>
        ) : null}
      </div>
      {licence.state !== "activated" && held && !activation ? (
        <Button size="sm" aria-haspopup="dialog" onClick={() => setAsking(true)}>
          {kept ? "Go on" : another ? "Activate again" : "Activate"}
        </Button>
      ) : null}
      {asking && held ? (
        <Final
          title={kept ? `Go on with the activation of ${image.name} on ${image.worker_name}?` : service ? `Ask Microsoft again for ${image.name} on ${image.worker_name}?` : another ? `Use another activation for ${image.name} on ${image.worker_name}?` : `Activate ${image.name} on ${image.worker_name}?`}
          action={verb}
          name={KEY_NAME}
          last={kept ? "Microsoft is not asked again." : another && !service ? "This may use another activation of your key. One that Microsoft has counted cannot be taken back." : "An activation that Microsoft has counted cannot be taken back."}
          leaves
          onConfirm={async (proof) => {
            const result = await send("activate", `/api/v1/admin/windows/images/${image.worker}/activation`, { method: "POST", body: another ? { proof, another_activation: true } : { proof } }, "The activation is asked for.");
            return result.ok ? null : result.error;
          }}
          onClose={() => setAsking(false)}
        >
          {service ? <span>Microsoft&apos;s service had an error the last time. That says nothing about your key, and no activation was granted.</span> : another ? <span>Microsoft was asked for this image before. This may use another activation of your key.</span> : null}
          {kept ? (
            <span>Microsoft may have activated a copy of this image, and the worker keeps it. It now looks at what that Windows says and finishes the image, without a network. That takes a few minutes and uses no other activation.</span>
          ) : (
            <span>
              The worker turns the image into {editionName(held.edition)} with the key that ends in {held.ends_in}. That takes about an hour. Only while Microsoft&apos;s service has an error does the worker ask again, three times at most, which can take another half hour. The image takes no jobs meanwhile, and none afterwards if Microsoft refuses. The activation is this image's alone: an image you build later needs another.
            </span>
          )}
        </Final>
      ) : null}
    </li>
  );
}
