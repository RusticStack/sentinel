import type { Metadata } from "next";
import { TopBar } from "@/components/shell/top-bar";
import { Created } from "@/features/github-app/created";

export const metadata: Metadata = { title: "GitHub App" };

export default function GithubAppCreatedPage() {
  return (
    <>
      <TopBar page="Connect GitHub" />
      <Created />
    </>
  );
}
