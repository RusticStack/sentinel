"use client";
import * as Primitive from "@ui-sdk/react/toast";
import { Button } from "./button";
import { CircleCheckIcon, OctagonXIcon, TriangleAlertIcon, XIcon } from "./icons";

const queue = Primitive.createToaster({ duration: 6000 });

/** Says what became of a change. `toast.success`, `toast.warning`; an error stays until it is dismissed. */
export const toast = Object.assign((...said: Parameters<typeof queue>) => queue(...said), {
  success: queue.success,
  warning: queue.warning,
  error: (title: string, options?: Parameters<typeof queue.error>[1]) => queue.error(title, { duration: Infinity, ...options }),
  dismiss: queue.dismiss,
});

/** Once, in the layout. At most three show, the newest at the bottom. */
export function Toaster() {
  return (
    <Primitive.ToastRegion toaster={queue} expanded maxVisible={3} className="fixed inset-auto right-4 bottom-4 m-0 w-[min(24rem,calc(100vw-2rem))] overflow-visible border-0 bg-transparent p-0">
      {({ type }) => (
        <Primitive.Toast className="absolute right-0 bottom-0 h-(--toast-height) w-full rounded-lg bg-popover text-sm text-popover-foreground shadow-overlay transition-[transform,opacity] duration-[180ms] ease-out [transform:translate(var(--toast-swipe-x,0px),calc(var(--toast-swipe-y,0px)-var(--toast-offset,0px)-var(--toast-index)*0.5rem))] data-swiping:transition-none data-ending-style:opacity-0 data-starting-style:[transform:translateY(4px)] data-starting-style:opacity-0">
          <div className="flex items-start gap-2.5 p-3">
            {type === "success" ? <CircleCheckIcon className="mt-0.5 size-4 text-pass" /> : null}
            {type === "warning" ? <TriangleAlertIcon className="mt-0.5 size-4 text-warn" /> : null}
            {type === "error" ? <OctagonXIcon className="mt-0.5 size-4 text-fail" /> : null}
            <div className="min-w-0 flex-1">
              <Primitive.ToastTitle className="font-medium" />
              <Primitive.ToastDescription className="text-muted-foreground" />
            </div>
            <Primitive.ToastAction render={<Button size="sm" className="-my-1" />} />
            <Primitive.ToastClose render={<Button variant="ghost" size="icon-sm" className="-my-1 -mr-1" />} aria-label="Dismiss">
              <XIcon />
            </Primitive.ToastClose>
          </div>
        </Primitive.Toast>
      )}
    </Primitive.ToastRegion>
  );
}
