import type { Metadata } from "next";
import { TopBar } from "@/components/shell/top-bar";
import { Installed } from "@/features/github-app/installed";

export const metadata: Metadata = { title: "GitHub installation" };

export default function GithubAppInstalledPage() {
  return (
    <>
      <TopBar page="Connect GitHub" />
      <Installed />
    </>
  );
}
