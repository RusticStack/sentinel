import type { Metadata } from "next";
import { Installed } from "@/features/github-app/installed";

export const metadata: Metadata = { title: "GitHub installation" };

export default function GithubAppInstalledPage() {
  return (
    <main id="main" className="mx-auto max-w-xl px-4 py-16">
      <Installed />
    </main>
  );
}
