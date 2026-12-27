import type { Metadata } from "next";
import { platformOnly } from "@/server/organizations";

export const metadata: Metadata = { title: { default: "Platform", template: "%s · Platform | Sentinel" } };

export default async function PlatformLayout({ children }: LayoutProps<"/platform">) {
  await platformOnly();
  return children;
}
