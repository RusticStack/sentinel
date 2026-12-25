import type { Metadata } from "next";
import { Notice } from "@/ui/notice";

export const metadata: Metadata = { title: "Not found" };

export default function NotFound() {
  return (
    <Notice title="Nothing here that you can see">
      <p>The address may be mistyped, the run may have been removed, or your account may not have access to it.</p>
    </Notice>
  );
}
